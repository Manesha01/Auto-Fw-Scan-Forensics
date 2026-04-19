#!/usr/bin/env python3
"""
generate_keys.py — generate RSA key pair for firmware signing.

Run from inside integrity_standalone/:
    python scripts/generate_keys.py
    python scripts/generate_keys.py --bits 2048
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.resolve()))


def main():
    parser = argparse.ArgumentParser(description="Generate RSA key pair")
    parser.add_argument("--bits", type=int, default=4096, choices=[2048, 3072, 4096])
    args = parser.parse_args()

    try:
        from Crypto.PublicKey import RSA
    except ImportError:
        print("[!] pycryptodome not installed. Run: pip install pycryptodome")
        sys.exit(1)

    print(f"[+] Generating {args.bits}-bit RSA key pair…")
    key = RSA.generate(args.bits)

    out  = Path(__file__).parent.parent
    priv = out / "private.pem"
    pub  = out / "public.pem"

    priv.write_bytes(key.export_key())
    pub.write_bytes(key.publickey().export_key())

    print(f"[✔] Private key: {priv}")
    print(f"[✔] Public key:  {pub}")
    print("\n[!] Keep private.pem secure — only public.pem is needed for verification.")


if __name__ == "__main__":
    main()
