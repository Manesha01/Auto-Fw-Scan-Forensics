#!/usr/bin/env python3
"""
populate_baseline.py — populate baseline.db from clean firmware samples.

Run from inside the integrity_standalone/ folder:

    python scripts/populate_baseline.py --model "TP-Link_WR940N" --dir samples/clean/tplink_wr940n
    python scripts/populate_baseline.py --model "TP-Link_Archer_C5" --dir samples/clean/tplink_archer_c5
    python scripts/populate_baseline.py --model "ASUS_RT-AC88U" --dir samples/clean/asus_rt_ac88u
    python scripts/populate_baseline.py --model "DD-WRT_Misc" --dir samples/clean/ddwrt_misc
"""
import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

# Add the parent directory (integrity_standalone/) to sys.path so we can import
# baseline_db and core from there directly.
sys.path.insert(0, str(Path(__file__).parent.parent.resolve()))

from baseline_db import init_baseline_db, add_trusted_component
from core        import infer_component_name   # shared mapping — never drifts

CRITICAL_COMPONENTS = [
    "u-boot.bin", "vmlinux", "zImage", "Image",
    "rootfs.squashfs", "init", "busybox",
]

SUPPORTED_EXTENSIONS = (".bin", ".img", ".fw", ".trx")


def compute_sha256(path: str):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest().lower()
    except Exception as e:
        print(f"[!] Hash failed for {path}: {e}")
        return None


def extract_binwalk(fw_path: str, out_dir: str) -> bool:
    try:
        cmd = ["binwalk", "-e", "-M", "-q", "-C", out_dir, fw_path]
        r   = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        return r.returncode == 0
    except FileNotFoundError:
        print("[!] binwalk not found — skipping component extraction.")
        return False
    except Exception as e:
        print(f"[!] binwalk failed: {e}")
        return False


def find_components(root_dir: str) -> dict:
    found = {}
    root  = Path(root_dir)
    extracted = [d for d in root.iterdir() if d.is_dir() and ".extracted" in d.name]
    for sd in (extracted or [root]):
        for fp in sd.rglob("*"):
            if fp.is_file() and fp.name in CRITICAL_COMPONENTS:
                found[fp.name] = str(fp)
                print(f"    → Found component: {fp.name}")
    return found


def main():
    parser = argparse.ArgumentParser(
        description="Populate baseline.db from clean firmware samples"
    )
    parser.add_argument("--model",  required=True,
                        help="Device model name — must match exactly what analysis will infer "
                             "(e.g. 'TP-Link_WR940N')")
    parser.add_argument("--dir",    required=True,
                        help="Directory containing clean firmware files")
    parser.add_argument("--unpack", action="store_true",
                        help="Unpack with binwalk and also hash internal components")
    args = parser.parse_args()

    if not os.path.isdir(args.dir):
        print(f"[!] Directory not found: {args.dir}", file=sys.stderr)
        sys.exit(1)

    init_baseline_db()
    print(f"[+] Scanning: {args.dir}")
    added = 0

    fw_files = [
        os.path.join(args.dir, f)
        for f in os.listdir(args.dir)
        if f.lower().endswith(SUPPORTED_EXTENSIONS)
    ]

    if not fw_files:
        print(f"[!] No firmware files ({', '.join(SUPPORTED_EXTENSIONS)}) found in {args.dir}")
        return

    for fw in fw_files:
        basename = os.path.basename(fw)
        print(f"\n  → Processing: {basename}")

        sha = compute_sha256(fw)
        if sha:
            comp_name = infer_component_name(basename)
            exp_size  = os.path.getsize(fw)
            if add_trusted_component(args.model, comp_name, sha, exp_size):
                print(f"    [✔] Added: {comp_name} ({sha[:8]}…)  [{exp_size:,} bytes]")
                added += 1

        if args.unpack:
            print("    → Unpacking with binwalk…")
            with tempfile.TemporaryDirectory() as tmp:
                if extract_binwalk(fw, tmp):
                    for comp_name, comp_path in find_components(tmp).items():
                        cs = compute_sha256(comp_path)
                        if cs:
                            es = os.path.getsize(comp_path)
                            if add_trusted_component(args.model, comp_name, cs, es):
                                print(f"    [✔] Added component: {comp_name} ({cs[:8]}…)")
                                added += 1
                else:
                    print("    [!] Skipping component hashing")

    print(f"\n[✔] Done — {added} entries added for model '{args.model}'")


if __name__ == "__main__":
    main()
