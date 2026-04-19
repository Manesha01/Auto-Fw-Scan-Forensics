# checks.py  —  Original heuristic checks (timestamp, permissions, version, metadata)
import os
import re
import stat
import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional


def _extract_version_string(content: str):
    patterns = [
        r'v\d+\.\d+\.\d+[a-zA-Z0-9]*',   # v1.2.3, v2.1b03
        r'\d+\.\d+\.\d+',                  # 2.1.5
        r'\d{4}\.\d{2}\.\d{2}',            # 2025.07.01
        r'R\d+\.\d+[A-Z]\d+',              # R2.1B03 (TP-Link style)
    ]
    for p in patterns:
        m = re.search(p, content)
        if m:
            return m.group(0)
    return None


# ── Check 1: Timestamp anomalies ───────────────────────────────────────────
def check_timestamp_anomalies(file_path: Path) -> List[Dict[str, Any]]:
    alerts = []
    try:
        st    = file_path.stat()
        mtime = datetime.datetime.fromtimestamp(st.st_mtime, tz=datetime.timezone.utc)
        ctime = datetime.datetime.fromtimestamp(st.st_ctime, tz=datetime.timezone.utc)
        now   = datetime.datetime.now(tz=datetime.timezone.utc)

        if mtime > now:
            alerts.append({
                "type":     "future_timestamp",
                "file":     str(file_path),
                "severity": "high",
                "message":  f"Modification time is in the future: {mtime.strftime('%Y-%m-%d %H:%M:%S UTC')}",
                "evidence": f"mtime={mtime.isoformat()}",
            })
        if ctime > now:
            alerts.append({
                "type":     "future_ctime",
                "file":     str(file_path),
                "severity": "medium",
                "message":  f"Creation/change time is in the future: {ctime.strftime('%Y-%m-%d %H:%M:%S UTC')}",
                "evidence": f"ctime={ctime.isoformat()}",
            })
        if mtime.year < 2000 or (now.year - mtime.year) > 10:
            alerts.append({
                "type":     "suspicious_backdate",
                "file":     str(file_path),
                "severity": "medium",
                "message":  f"Suspiciously old modification time: {mtime.strftime('%Y-%m-%d')}",
                "evidence": f"mtime={mtime.isoformat()}",
            })
    except OSError as e:
        alerts.append({
            "type":     "timestamp_error",
            "file":     str(file_path),
            "severity": "low",
            "message":  "Failed to read timestamps",
            "evidence": str(e),
        })
    return alerts


# ── Check 2: File permissions ──────────────────────────────────────────────
def check_permissions(file_path: Path) -> List[Dict[str, Any]]:
    alerts = []
    try:
        perm = stat.S_IMODE(file_path.stat().st_mode)

        if perm & stat.S_IWOTH:
            try:
                rel = file_path.relative_to(file_path.parent.parent)
            except ValueError:
                rel = file_path
            if any(p in str(rel).lower() for p in ["config", "etc", "init.d", "bin", "sbin"]):
                alerts.append({
                    "type":     "unsafe_permission",
                    "file":     str(file_path),
                    "severity": "high",
                    "message":  "World-writable file in sensitive directory",
                    "evidence": f"permissions={oct(perm)}",
                })

        if stat.S_IXUSR & perm and "etc" in file_path.parts:
            alerts.append({
                "type":     "executable_in_config",
                "file":     str(file_path),
                "severity": "high",
                "message":  "Executable file in configuration directory",
                "evidence": f"permissions={oct(perm)}",
            })
    except OSError:
        pass
    return alerts


# ── Check 3: Version string consistency ───────────────────────────────────
def check_version_consistency(file_path: Path) -> List[Dict[str, Any]]:
    alerts = []
    try:
        with open(file_path, "rb") as f:
            sample = f.read(4096)
        if b"\x00" in sample[:512]:
            return alerts   # binary file — skip
        version = _extract_version_string(sample.decode("utf-8", errors="ignore"))
        if version:
            alerts.append({
                "type":     "version_detected",
                "file":     str(file_path),
                "severity": "info",
                "message":  "Detected version string",
                "evidence": version,
            })
    except Exception:
        pass
    return alerts


# ── Check 4: File metadata / magic bytes ──────────────────────────────────
def check_metadata_integrity(file_path: Path) -> List[Dict[str, Any]]:
    alerts = []
    try:
        with open(file_path, "rb") as f:
            header = f.read(16)

        if header.startswith(b"\x7fELF"):
            if len(header) >= 6:
                ei_class, ei_data = header[4], header[5]
                if ei_class not in (1, 2) or ei_data not in (1, 2):
                    alerts.append({
                        "type":     "corrupted_elf_header",
                        "file":     str(file_path),
                        "severity": "high",
                        "message":  "Invalid ELF header fields",
                        "evidence": f"class={ei_class}, data={ei_data}",
                    })

        elif header.startswith(b"hsqs") or header.startswith(b"sqsh"):
            pass  # valid SquashFS

        elif file_path.name.lower() in {"u-boot.bin", "vmlinux", "zimage", "image"}:
            alerts.append({
                "type":     "missing_magic_bytes",
                "file":     str(file_path),
                "severity": "high",
                "message":  "Expected known binary format but magic bytes missing",
                "evidence": f"first_4_bytes={header[:4].hex()}",
            })

        for vendor in [b"TP-LINK", b"D-Link", b"Netgear", b"OpenWrt", b"ASUS"]:
            if vendor in header:
                alerts.append({
                    "type":     "vendor_id_found",
                    "file":     str(file_path),
                    "severity": "info",
                    "message":  "Vendor ID detected in header",
                    "evidence": vendor.decode(),
                })
                break
    except Exception:
        pass
    return alerts


# ── Check 5: Relative size deviation against baseline (NEW) ───────────────
def check_size_deviation(
    file_path: Path,
    expected_size: int,
    actual_size: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """
    Compare actual file size against the trusted baseline size.
    Three escalating severity tiers:
      >  5% deviation → MEDIUM
      > 15% deviation → HIGH
      > 30% deviation → CRITICAL
    """
    alerts = []
    if not expected_size or expected_size <= 0:
        return alerts
    try:
        act       = actual_size if actual_size is not None else file_path.stat().st_size
        deviation = abs(act - expected_size) / expected_size

        if deviation > 0.30:
            severity = "critical"
            message  = (f"File size deviates {deviation:.1%} from baseline — "
                        f"likely truncated or heavily padded")
        elif deviation > 0.15:
            severity = "high"
            message  = (f"File size deviates {deviation:.1%} from baseline — "
                        f"possible data injection or removal")
        elif deviation > 0.05:
            severity = "medium"
            message  = (f"File size deviates {deviation:.1%} from baseline — "
                        f"minor structural change detected")
        else:
            return alerts   # within 5 % tolerance — no alert

        alerts.append({
            "type":     "size_deviation",
            "file":     str(file_path),
            "severity": severity,
            "message":  message,
            "evidence": (
                f"expected={expected_size:,} bytes  "
                f"actual={act:,} bytes  "
                f"delta={act - expected_size:+,} bytes  "
                f"({deviation:.1%})"
            ),
        })
    except Exception as e:
        alerts.append({
            "type":     "size_check_error",
            "file":     str(file_path),
            "severity": "low",
            "message":  "Could not perform size deviation check",
            "evidence": str(e),
        })
    return alerts


# ── Main entry point ───────────────────────────────────────────────────────
def run_heuristic_checks(
    input_path,
    baseline_info: dict = None,
    expected_size: Optional[int] = None,    # ← NEW: baseline size passed from core.py
) -> Dict[str, Any]:
    """
    Run heuristic checks on a firmware file or unpacked directory.

    Parameters
    ----------
    input_path    : path to the firmware .bin file or an unpacked directory
    baseline_info : {component_name: expected_size} dict  (directory mode only)
    expected_size : expected byte-size from the baseline DB (file mode).
                    When supplied, a relative size-deviation check is performed.
    """
    input_path = Path(input_path)

    # ── File mode ──
    if input_path.is_file():
        alerts = []
        alerts.extend(check_timestamp_anomalies(input_path))
        alerts.extend(check_metadata_integrity(input_path))

        # Absolute size sanity — tightened thresholds
        # (was >50 MB / <50 KB — too coarse for typical router firmware)
        try:
            actual_size = input_path.stat().st_size
            if actual_size > 16 * 1024 * 1024:          # > 16 MB
                alerts.append({
                    "type":     "abnormal_size",
                    "file":     str(input_path),
                    "severity": "medium",
                    "message":  f"Firmware unusually large: {actual_size / (1024**2):.2f} MB (threshold: 16 MB)",
                    "evidence": f"actual={actual_size:,} bytes",
                })
            elif actual_size < 100 * 1024:              # < 100 KB
                alerts.append({
                    "type":     "abnormal_size",
                    "file":     str(input_path),
                    "severity": "high",
                    "message":  f"Firmware unusually small: {actual_size / 1024:.1f} KB (threshold: 100 KB)",
                    "evidence": f"actual={actual_size:,} bytes",
                })
        except Exception as e:
            actual_size = None
            alerts.append({
                "type":     "size_check_failed",
                "file":     str(input_path),
                "severity": "low",
                "message":  "Failed to read file size",
                "evidence": str(e),
            })

        # Relative size deviation against baseline (only runs when expected_size known)
        if expected_size and expected_size > 0:
            alerts.extend(check_size_deviation(input_path, expected_size, actual_size))

        non_info = [a for a in alerts if a["severity"] in ("critical", "high", "medium")]
        return {"heuristic_passed": len(non_info) == 0, "heuristic_alerts": alerts}

    # ── Directory mode (unpacked firmware) ──
    elif input_path.is_dir():
        alerts = []
        for fp in input_path.rglob("*"):
            if not fp.is_file():
                continue
            if fp.stat().st_size > 10 * 1024 * 1024:
                if fp.name.lower() not in {"u-boot.bin", "vmlinux", "image", "zimage"}:
                    continue
            alerts.extend(check_timestamp_anomalies(fp))
            alerts.extend(check_permissions(fp))
            alerts.extend(check_version_consistency(fp))
            alerts.extend(check_metadata_integrity(fp))

        if baseline_info:
            for comp_name, exp_size in baseline_info.items():
                cp = input_path / comp_name
                if cp.exists():
                    alerts.extend(check_size_deviation(cp, exp_size))

        non_info = [a for a in alerts if a["severity"] in ("critical", "high", "medium")]
        return {"heuristic_passed": len(non_info) == 0, "heuristic_alerts": alerts}

    else:
        return {
            "heuristic_passed": False,
            "heuristic_alerts": [{
                "type":     "invalid_input",
                "severity": "critical",
                "message":  "Path is neither a file nor a directory",
                "evidence": str(input_path),
            }],
        }
