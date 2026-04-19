import hashlib
import os
from pathlib import Path
from typing import Dict, Optional

from baseline_db import get_trusted_entry


def compute_file_sha256(file_path: str) -> Optional[str]:
    """SHA-256 via chunked reads — safe for large firmware files."""
    if not os.path.isfile(file_path):
        return None
    h = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest().lower()
    except Exception as e:
        print(f"[!] Hash failed for {file_path}: {e}")
        return None


def compare_with_baseline(
    file_path:      str,
    device_model:   str,
    component_name: str,
) -> Dict:
    """
    Compare a firmware file against the trusted baseline DB.

    Returns a dict with keys:
        component, match, expected_sha256, actual_sha256, deviation_percent, error
    """
    result = {
        "component":          component_name,
        "match":              False,
        "expected_sha256":    None,
        "actual_sha256":      None,
        "deviation_percent":  None,
        "error":              None,
    }

    # Step 1 — look up baseline entry
    entry = get_trusted_entry(device_model, component_name)
    if not entry:
        result["error"] = (
            f"No baseline entry for model='{device_model}' "
            f"component='{component_name}'"
        )
        return result

    expected_hash = entry["expected_sha256"]
    expected_size = entry.get("expected_size")

    # Step 2 — hash the file
    actual_hash = compute_file_sha256(file_path)
    if not actual_hash:
        result["error"] = "Could not compute SHA-256 (file unreadable)"
        return result

    result["expected_sha256"] = expected_hash
    result["actual_sha256"]   = actual_hash
    result["match"]           = (expected_hash == actual_hash)

    # Step 3 — size deviation (if baseline has a stored size)
    if expected_size and expected_size > 0:
        try:
            actual_size = os.path.getsize(file_path)
            result["deviation_percent"] = round(
                abs(actual_size - expected_size) / expected_size * 100, 2
            )
        except OSError:
            pass

    return result
