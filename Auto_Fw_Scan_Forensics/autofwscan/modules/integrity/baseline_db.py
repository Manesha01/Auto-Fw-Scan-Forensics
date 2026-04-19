import sqlite3
import contextlib
from pathlib import Path
from typing import Optional, List, Tuple

# ── Paths ──────────────────────────────────────────────────────────────────
_HERE        = Path(__file__).parent.resolve()   # integrity_standalone/
DB_PATH      = _HERE / "baseline.db"
SCHEMA_PATH  = _HERE / "baseline_schema.sql"


# ── Connection helper ──────────────────────────────────────────────────────
@contextlib.contextmanager
def _conn():
    """Open, yield a connection, commit on success, rollback on error."""
    con = sqlite3.connect(str(DB_PATH), timeout=10)
    con.execute("PRAGMA journal_mode=WAL;")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


# ── Initialise ─────────────────────────────────────────────────────────────
def init_baseline_db() -> None:
    if not DB_PATH.exists():
        print(f"[+] Creating baseline database: {DB_PATH}")
        if not SCHEMA_PATH.exists():
            raise FileNotFoundError(f"Schema not found: {SCHEMA_PATH}")
        schema = SCHEMA_PATH.read_text(encoding="utf-8")
        with _conn() as con:
            con.executescript(schema)
    else:
        print(f"[i] Baseline DB: {DB_PATH}")


# ── Write ──────────────────────────────────────────────────────────────────
def add_trusted_component(
    device_model:    str,
    component_name:  str,
    sha256:          str,
    expected_size:   Optional[int] = None,
    version:         Optional[str] = None,
) -> bool:
    try:
        with _conn() as con:
            con.execute(
                """
                INSERT OR REPLACE INTO baseline
                    (device_model, component_name, expected_sha256, expected_size, version)
                VALUES (?, ?, ?, ?, ?)
                """,
                (device_model, component_name, sha256.lower(), expected_size, version),
            )
        return True
    except Exception as e:
        print(f"[!] DB insert failed: {e}")
        return False


# ── Read ───────────────────────────────────────────────────────────────────
def get_trusted_entry(device_model: str, component_name: str) -> Optional[dict]:
    """Return {'expected_sha256', 'expected_size', 'version'} or None."""
    try:
        with _conn() as con:
            cur = con.execute(
                """
                SELECT expected_sha256, expected_size, version
                FROM baseline
                WHERE device_model = ? AND component_name = ?
                """,
                (device_model, component_name),
            )
            row = cur.fetchone()
        if row:
            return {
                "expected_sha256": row[0].lower(),
                "expected_size":   row[1],
                "version":         row[2],
            }
        return None
    except Exception as e:
        print(f"[!] DB query failed: {e}")
        return None


def get_trusted_hash(device_model: str, component_name: str) -> Optional[str]:
    entry = get_trusted_entry(device_model, component_name)
    return entry["expected_sha256"] if entry else None


def list_all_entries() -> List[Tuple]:
    """Return all rows as (id, model, component, sha256, size, version, timestamp)."""
    try:
        with _conn() as con:
            cur = con.execute(
                "SELECT id, device_model, component_name, expected_sha256, "
                "expected_size, version, timestamp FROM baseline "
                "ORDER BY device_model, component_name"
            )
            return cur.fetchall()
    except Exception as e:
        print(f"[!] DB list failed: {e}")
        return []
