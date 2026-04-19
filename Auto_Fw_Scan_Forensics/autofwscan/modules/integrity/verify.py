import hashlib
import os
from pathlib import Path


def _sha256_chunked(path: str) -> str:
    """Compute SHA-256 with chunked reads (safe for large files)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _verify_rsa(firmware_path: str, pubkey_path: str) -> bool:
    """Verify RSA-PKCS1v15/SHA-256 signature appended to the firmware."""
    try:
        from Crypto.PublicKey import RSA
        from Crypto.Signature import pkcs1_15
        from Crypto.Hash import SHA256

        pub  = RSA.import_key(Path(pubkey_path).read_text())
        data = Path(firmware_path).read_bytes()
        sig_size = pub.size_in_bytes()

        if len(data) <= sig_size:
            return False

        h = SHA256.new(data[:-sig_size])
        pkcs1_15.new(pub).verify(h, data[-sig_size:])
        return True
    except Exception as e:
        print(f"[!] RSA verification failed: {e}")
        return False


def _read_sidecar_hash(firmware_path: str):
    """Read expected hash from <firmware>.sha256 sidecar file, or None."""
    sidecar = firmware_path + ".sha256"
    if not os.path.exists(sidecar):
        return None
    try:
        line = Path(sidecar).read_text(encoding="utf-8").strip().splitlines()[0]
        # "hash *filename"  or  "hash  filename"  or bare hash
        if " *" in line:
            return line.split(" *")[0].strip().lower()
        if "  " in line:
            return line.split("  ")[0].strip().lower()
        if len(line) == 64:
            return line.lower()
    except Exception as e:
        print(f"[!] Could not read sidecar {sidecar}: {e}")
    return None


def verify_signature_and_hash(firmware_path: str, pubkey_path=None) -> dict:
    """
    Run all available cryptographic checks.

    Returns:
        crypto_passed   bool   — True only if at least one check ran and passed
        hash_match      bool
        signature_valid bool
        actual_sha256   str
        errors          list[str]
    """
    result = {
        "crypto_passed":   False,
        "hash_match":      False,
        "signature_valid": False,
        "actual_sha256":   None,
        "errors":          [],
    }

    # Compute SHA-256
    try:
        sha256 = _sha256_chunked(firmware_path)
        result["actual_sha256"] = sha256
    except Exception as e:
        result["errors"].append(f"Cannot read firmware file: {e}")
        return result

    # Sidecar hash check
    expected = _read_sidecar_hash(firmware_path)
    if expected:
        result["hash_match"] = (sha256 == expected)
        if not result["hash_match"]:
            result["errors"].append(
                f"Hash mismatch — expected {expected[:16]}…, got {sha256[:16]}…"
            )
    else:
        result["errors"].append("No .sha256 sidecar file found — hash check skipped")

    # RSA signature check
    if pubkey_path and os.path.exists(pubkey_path):
        result["signature_valid"] = _verify_rsa(firmware_path, pubkey_path)
        if not result["signature_valid"]:
            result["errors"].append("RSA signature verification failed")
    else:
        result["errors"].append("No public key provided — RSA check skipped")

    # Overall crypto_passed
    hash_ok = result["hash_match"] if expected else True
    sig_ok  = result["signature_valid"] if (pubkey_path and os.path.exists(str(pubkey_path))) else True
    checks_ran = bool(expected) or bool(pubkey_path and os.path.exists(str(pubkey_path)))
    result["crypto_passed"] = checks_ran and hash_ok and sig_ok

    return result
