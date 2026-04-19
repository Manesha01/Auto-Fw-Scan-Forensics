# modules/dynamic/sandbox.py
# ─────────────────────────────────────────────────────────────────────────────
# Original run_scanner() logic fully preserved (including forensic TXT report).
# Dashboard integration added below — run_dynamic_analysis() and _save_report().
# ─────────────────────────────────────────────────────────────────────────────

# pkg_resources was removed in Python 3.12 — shim all attributes intelhex uses
try:
    import pkg_resources # type: ignore
except ImportError:
    import types, sys
    pkg_resources = types.ModuleType("pkg_resources")
    pkg_resources.require            = lambda *a, **kw: None
    pkg_resources.resource_filename  = lambda *a, **kw: ""
    pkg_resources.resource_string    = lambda *a, **kw: b""
    pkg_resources.resource_exists    = lambda *a, **kw: False
    pkg_resources.resource_stream    = lambda *a, **kw: None
    pkg_resources.get_distribution   = lambda *a, **kw: None
    pkg_resources.DistributionNotFound = Exception
    pkg_resources.VersionConflict     = Exception
    sys.modules["pkg_resources"] = pkg_resources

from intelhex import IntelHex
from unicorn import *
from unicorn.arm_const import *
import os
import sys
import json
import argparse
import datetime
from datetime import datetime as _dt     # used by run_scanner() TXT report
from pathlib import Path


# ── Global flags (used by run_scanner / standalone CLI only) ──────────────────
anomaly_detected = False
anomaly_details  = ""


# ── ORIGINAL: Security guard hook ────────────────────────────────────────────

def security_guard_hook(mu, address, size, user_data):
    global anomaly_detected, anomaly_details
    """
    Monitors every instruction. If the CPU tries to execute from the RAM,
    it triggers the anomaly detection and kills the emulation.
    """
    if 0x20000000 <= address <= 0x20004FFF:
        # Save the evidence for the report
        anomaly_detected = True
        anomaly_details  = f"RAM Execution hijacked at Memory Address: {hex(address)}"

        print(f"\n[!!!] SECURITY ALERT [!!!]")
        print(f"[CRITICAL] ANOMALY DETECTED: Execution from RAM detected at {hex(address)}!")
        print(f"[THREAT] Buffer Overflow / Shellcode Injection suspected.")
        print(f"[ACTION] Security Policy Violated. Killing Emulation.")
        mu.emu_stop()


# ── ORIGINAL: HDAPS engine hooks ─────────────────────────────────────────────

def simple_logger(mu, access, address, size, value, user_data):
    """Logs data writes to RAM and Peripherals for forensics."""
    if access == UC_MEM_WRITE and address >= 0x20000000:
        print(f"[MONITOR] Data Write: {value} -> {hex(address)}")


def hdaps_indestructible_hook(mu, access, address, size, value, user_data):
    """HDAPS LOGIC: Bypasses missing hardware crashes by faking success."""
    return True


# ── ORIGINAL: run_scanner() — unchanged ──────────────────────────────────────

def run_scanner(file_path):
    global anomaly_detected, anomaly_details
    anomaly_detected = False    # Reset for new scans
    anomaly_details  = ""

    print(f"--- HDAPS Sandbox Scanning: {os.path.basename(file_path)} ---")

    if not os.path.exists(file_path):
        print("Error: Firmware file not found. Check your file path.")
        return

    ih       = IntelHex(file_path)
    bin_data = ih.tobinarray()

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)

    print("Initializing Virtual Memory & HDAPS Engine...")
    try:
        mu.mem_map(0x00000000, 4096)
        mu.mem_write(0x00000000, bytes(bin_data)[:4096])

        mu.mem_map(0x08000000, 1024 * 1024)
        mu.mem_write(0x08000000, bytes(bin_data))

        mu.mem_map(0x20000000, 128 * 1024)
        mu.mem_map(0x40000000, 1024 * 1024)
        mu.mem_map(0xfffff000, 0x1000)
        mu.mem_map(0xE0000000, 1024 * 1024)
    except UcError as e:
        print(f"Setup Error: {e}")
        return

    mu.hook_add(UC_HOOK_CODE,               security_guard_hook)
    mu.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, hdaps_indestructible_hook)
    mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED,  hdaps_indestructible_hook)
    mu.hook_add(UC_HOOK_MEM_WRITE,          simple_logger)

    try:
        print("Emulation executing... (Monitoring for anomalous behavior...)\n")

        entry_point_bytes = mu.mem_read(0x08000004, 4)
        entry_point = int.from_bytes(entry_point_bytes, byteorder='little')

        mu.emu_start(entry_point, 0x08000000 + len(bin_data), timeout=50000)

    except UcError as e:
        print(f"\n[SYSTEM] Emulation Stopped: {e}")

    # ── Generate forensic TXT report ──────────────────────────────────────────
    report_filename = f"HDAPS_Report_{os.path.basename(file_path)}.txt"
    report_path     = os.path.join(os.path.dirname(file_path), report_filename)

    with open(report_path, "w") as f:
        f.write("====================================================\n")
        f.write("      HDAPS DYNAMIC ANALYSIS FORENSIC REPORT\n")
        f.write("====================================================\n")
        f.write(f"Date & Time : {_dt.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Target File : {os.path.basename(file_path)}\n")
        f.write(f"File Size   : {len(bin_data)} bytes\n")
        f.write("----------------------------------------------------\n")
        f.write("ENGINE STATUS:\n")
        f.write("- HDAPS Engine     : ACTIVE (Missing Peripherals Stubbed)\n")
        f.write("- Security Monitor : ACTIVE (Instruction-Level Hooks)\n")
        f.write("----------------------------------------------------\n")
        f.write("ANALYSIS RESULTS:\n")

        if anomaly_detected:
            f.write("[CRITICAL] MALWARE SIGNATURE DETECTED!\n")
            f.write("Threat Type : Buffer Overflow / Code Injection\n")
            f.write(f"Details     : {anomaly_details}\n")
            f.write("Action Taken: Emulation forcefully terminated to prevent payload execution.\n")
            f.write("FINAL VERDICT: INFECTED (High Severity)\n")
        else:
            f.write("[OK] No anomalies detected during execution.\n")
            f.write("Threat Type : None\n")
            f.write("Action Taken: Firmware maintained stability and executed safely.\n")
            f.write("FINAL VERDICT: SAFE (Clean Baseline)\n")

        f.write("====================================================\n")

    print(f"\n[SYSTEM] Forensic Report successfully saved to: {report_path}")


# ── Dashboard integration: headless runner ────────────────────────────────────

def run_dynamic_analysis(
    hex_path:         str,
    report_dir:       str,
    progress_callback = None,   # fn(str) → updates dashboard card status label
    log_callback      = None,   # fn(str) → streams lines to the GUI log window
) -> str:
    """
    Headless dynamic analysis for the dashboard background thread.
    Runs the HDAPS emulator, captures all output, saves a JSON report.
    Returns path to the saved JSON report.
    """
    os.makedirs(report_dir, exist_ok=True)

    def _p(msg: str):
        if progress_callback:
            progress_callback(msg)

    def _log(msg: str):
        if log_callback:
            log_callback(msg)
        print(msg)

    filename = os.path.basename(hex_path)
    _p("Initializing HDAPS sandbox…")
    _log(f"--- HDAPS Sandbox Scanning: {filename} ---")

    state = {
        "alerts":     [],
        "mem_writes": [],
        "stopped_by": None,
    }

    # ── Load HEX — segment-direct (no tobinarray, no padding arrays) ────────
    # tobinarray() fills the ENTIRE address space with 0xFF before copying data,
    # which creates 100+ MB arrays for typical STM32 HEX files.
    # Instead: call ih.gets() per segment to read only the real bytes.
    _p("Parsing HEX segments…")
    try:
        ih       = IntelHex(hex_path)
        segments = ih.segments()   # [(start, end), ...] — reads address table only
        if not segments:
            raise ValueError("HEX file contains no data segments")

        total_data = sum(e - s for s, e in segments)
        _log(f"[+] Parsed {filename}: {len(segments)} segment(s), "
             f"{total_data:,} bytes of real data")
        for seg_start, seg_end in segments:
            _log(f"    segment  {hex(seg_start)} – {hex(seg_end - 1)}  "
                 f"({seg_end - seg_start:,} bytes)")

    except Exception as e:
        _log(f"[-] Failed to parse HEX file: {e}")
        return _save_report(hex_path, report_dir, state, error=str(e))

    # ── Init emulator ─────────────────────────────────────────────────────────
    _p("Initializing virtual CPU (ARM Cortex-M, Thumb mode)…")
    _log("[*] Initializing Virtual Memory & HDAPS Engine...")
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)

    flash_end = 0x08000000   # tracks highest Flash address written

    try:
        mu.mem_map(0x00000000, 4096)
        mu.mem_map(0x08000000, 1024 * 1024)
        mu.mem_map(0x20000000, 128 * 1024)
        mu.mem_map(0x40000000, 1024 * 1024)
        mu.mem_map(0xfffff000, 0x1000)
        mu.mem_map(0xE0000000, 1024 * 1024)

        # Write each segment directly — ih.gets() reads only that range, no padding
        for seg_start, seg_end in segments:
            seg_bytes = ih.gets(seg_start, seg_end - seg_start)
            if seg_start < 0x00001000:                         # boot / vector table
                mu.mem_write(seg_start, seg_bytes)
            elif 0x08000000 <= seg_start < 0x09000000:        # Flash
                mu.mem_write(seg_start, seg_bytes)
                flash_end = max(flash_end, seg_end)
            # SRAM / peripheral segments are not pre-written (zeroed by mem_map)

        _log("[+] Memory regions mapped and written: Flash, SRAM, Peripherals, System")
    except UcError as e:
        _log(f"[-] Memory setup error: {e}")
        return _save_report(hex_path, report_dir, state, error=str(e))

    # ── Hooks (own closures — feed log_callback and state dict) ──────────────

    def _guard_hook(mu, address, size, ud):
        if 0x20000000 <= address <= 0x20004FFF:
            for l in [
                "",
                "╔══════════════════════════════════════════════╗",
                "║           ⚠  SECURITY ALERT  ⚠              ║",
                "╚══════════════════════════════════════════════╝",
                f"[CRITICAL] RAM Execution detected at {hex(address)}",
                "[THREAT]   Buffer Overflow / Shellcode Injection suspected",
                "[ACTION]   Security Policy Violated — killing emulation",
            ]:
                _log(l)
            state["alerts"].append({
                "type":     "ram_execution",
                "severity": "critical",
                "address":  hex(address),
                "message":  f"Execution from RAM at {hex(address)} — possible shellcode injection",
            })
            state["stopped_by"] = "security_guard"
            mu.emu_stop()

    def _write_hook(mu, access, address, size, value, ud):
        if access == UC_MEM_WRITE and address >= 0x20000000:
            _log(f"[MONITOR] Write: {hex(value)} → {hex(address)}")
            state["mem_writes"].append({"address": hex(address), "value": hex(value)})

    def _indestructible(mu, access, address, size, value, ud):
        return True

    mu.hook_add(UC_HOOK_CODE,               _guard_hook,
                begin=0x20000000, end=0x20004FFF)   # only intercept RAM execution
    mu.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, _indestructible)
    mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED,  _indestructible)
    mu.hook_add(UC_HOOK_MEM_WRITE,          _write_hook,
                begin=0x20000000, end=0x2001FFFF)   # only intercept SRAM writes

    # ── Emulate ───────────────────────────────────────────────────────────────
    _p("Emulation running — monitoring for anomalous behavior…")
    _log("\n[*] Emulation executing... (Monitoring for anomalous behavior...)\n")

    try:
        entry_bytes = mu.mem_read(0x08000004, 4)
        entry_point = int.from_bytes(entry_bytes, byteorder='little')
        _log(f"[*] Reset vector entry point: {hex(entry_point)}")

        mu.emu_start(entry_point, flash_end, timeout=50_000)

        if state["stopped_by"] != "security_guard":
            _log("\n[+] Emulation completed — no RAM-execution anomalies detected")
            state["stopped_by"] = "normal_exit"

    except UcError as e:
        _log(f"[SYSTEM] Emulation stopped: {e}")
        if state["stopped_by"] is None:
            state["stopped_by"] = f"uc_error: {e}"

    _p("Saving report…")
    return _save_report(hex_path, report_dir, state)


def _save_report(hex_path: str, report_dir: str, state: dict, error: str = None) -> str:
    """Persist results to a JSON report and return its path."""
    now        = datetime.datetime.now(datetime.timezone.utc)
    stem       = Path(hex_path).stem
    alerts     = state.get("alerts", [])
    mem_writes = state.get("mem_writes", [])
    stopped_by = state.get("stopped_by", "unknown")

    if error:
        verdict = "ERROR"
    elif any(a["severity"] == "critical" for a in alerts):
        verdict = "MALICIOUS"
    elif alerts:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    report = {
        "firmware":        os.path.basename(hex_path),
        "firmware_path":   str(Path(hex_path).resolve()),
        "timestamp":       now.isoformat().replace("+00:00", "Z"),
        "verdict":         verdict,
        "stopped_by":      stopped_by,
        "alert_count":     len(alerts),
        "mem_write_count": len(mem_writes),
        "alerts":          alerts,
        "mem_writes":      mem_writes[:50],
        "error":           error,
    }

    report_path = os.path.join(
        report_dir, f"dynamic_{stem}_{now.strftime('%Y%m%dT%H%M%SZ')}.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4)

    return report_path


# ── Standalone entry point ────────────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("\n[SYSTEM] Ready for analysis.")
        print("[ACTION REQUIRED] Please select a .hex file to run the scanner.")
        print('Example: python "sandbox.py" "C:\\Path\\To\\File.hex"\n')
        sys.exit()

    parser = argparse.ArgumentParser(description="HDAPS Dynamic Analysis Scanner")
    parser.add_argument("file_path", help="The full path to the .hex file to scan")
    args = parser.parse_args()
    run_scanner(args.file_path)