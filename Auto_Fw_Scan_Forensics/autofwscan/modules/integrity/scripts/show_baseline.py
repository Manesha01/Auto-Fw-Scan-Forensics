#!/usr/bin/env python3
"""
show_baseline.py — display all entries in the baseline database.

Run from inside integrity_standalone/:
    python scripts/show_baseline.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.resolve()))

from baseline_db import list_all_entries, DB_PATH


def main():
    rows = list_all_entries()
    if not rows:
        print(f"[i] Baseline database is empty or not found at: {DB_PATH}")
        return

    print(f"\n=== BASELINE DATABASE: {DB_PATH} ===\n")
    print(f"{'ID':<4} | {'MODEL':<22} | {'COMPONENT':<28} | {'SHA256':>16} | {'SIZE (bytes)':>14} | TIMESTAMP")
    print("-" * 115)
    for row in rows:
        id_, model, comp, sha256, size, version, ts = row
        print(f"{id_:<4} | {model:<22} | {comp:<28} | {sha256[:16]}… | {str(size or '—'):>14} | {ts}")
    print(f"\n[i] Total: {len(rows)} entries")


if __name__ == "__main__":
    main()
