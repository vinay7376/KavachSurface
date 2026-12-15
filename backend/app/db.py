"""SQLite persistence layer for snapshots, allowlist scope, SBOMs, and scan audit logs."""

from contextlib import contextmanager
import json
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional

from .config import DB_PATH, DEFAULT_ALLOWLIST
from .models import ScanSnapshot
from .storage_aws import (
    aws_get_latest_snapshot,
    aws_get_previous_snapshot,
    aws_get_snapshot_by_id,
    aws_list_snapshots,
    aws_save_snapshot,
    is_aws_storage_enabled,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS allowlist (
                domain TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                mode TEXT NOT NULL,
                approved_by TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_domain TEXT NOT NULL,
                action TEXT NOT NULL,
                allowed INTEGER NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS snapshots (
                snapshot_id TEXT PRIMARY KEY,
                target_domain TEXT NOT NULL,
                mode TEXT NOT NULL,
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS uploaded_sboms (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_domain TEXT NOT NULL,
                target_host TEXT NOT NULL DEFAULT '',
                filename TEXT NOT NULL,
                format TEXT NOT NULL,
                packages_json TEXT NOT NULL,
                uploaded_at TEXT NOT NULL
            )
            """
        )
        try:
            conn.execute("ALTER TABLE uploaded_sboms ADD COLUMN target_host TEXT NOT NULL DEFAULT ''")
        except sqlite3.OperationalError:
            pass
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS nvd_cpe_cache (
                cache_key TEXT PRIMARY KEY,
                cpe_uri TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                fetched_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS asn_cache (
                ip TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                fetched_at REAL NOT NULL
            )
            """
        )
        for item in DEFAULT_ALLOWLIST:
            conn.execute(
                """
                INSERT OR IGNORE INTO allowlist (domain, owner, mode, approved_by, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    item["domain"].lower(),
                    item["owner"],
                    item["mode"],
                    item["approved_by"],
                    utc_now_iso(),
                ),
            )
        conn.commit()


def list_allowlist() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT domain, owner, mode, approved_by, created_at FROM allowlist ORDER BY domain"
        ).fetchall()
        return [dict(r) for r in rows]


def add_allowlist_entry(domain: str, owner: str, mode: str, approved_by: str) -> Dict[str, Any]:
    from .engines.scope_gate import validate_domain_format

    norm = validate_domain_format(domain)
    clean_mode = mode.strip().lower()
    if clean_mode not in ("passive", "synthetic"):
        raise ValueError(f"Unsupported mode {mode!r}; expected 'passive' or 'synthetic'.")
    now = utc_now_iso()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO allowlist (domain, owner, mode, approved_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(domain) DO UPDATE SET
                owner=excluded.owner,
                mode=excluded.mode,
                approved_by=excluded.approved_by
            """,
            (norm, owner.strip(), clean_mode, approved_by.strip(), now),
        )
        conn.commit()
    return {"domain": norm, "owner": owner.strip(), "mode": clean_mode, "approved_by": approved_by.strip(), "created_at": now}


def delete_allowlist_entry(domain: str) -> bool:
    clean = (domain or "").strip().lower()
    if clean == "finbank-demo.local":
        raise ValueError("Protected baseline sandbox domain 'finbank-demo.local' cannot be removed.")
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM allowlist WHERE domain = ?", (clean,))
        conn.commit()
        return cur.rowcount > 0


def log_audit_event(target_domain: str, action: str, allowed: bool, reason: str) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO scan_audit_logs (target_domain, action, allowed, reason, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (target_domain.lower(), action, 1 if allowed else 0, reason, utc_now_iso()),
        )
        conn.commit()


def list_audit_logs(limit: int = 50) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, target_domain, action, allowed, reason, created_at FROM scan_audit_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["allowed"] = bool(d["allowed"])
            out.append(d)
        return out


def save_snapshot(snapshot: ScanSnapshot) -> None:
    if is_aws_storage_enabled():
        aws_save_snapshot(snapshot)
        return
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO snapshots (snapshot_id, target_domain, mode, created_at, payload_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                snapshot.snapshot_id,
                snapshot.target_domain.lower(),
                snapshot.mode,
                snapshot.created_at,
                snapshot.model_dump_json(),
            ),
        )
        conn.commit()


def get_latest_snapshot(target_domain: Optional[str] = None) -> Optional[ScanSnapshot]:
    if is_aws_storage_enabled():
        return aws_get_latest_snapshot(target_domain=target_domain)
    with get_conn() as conn:
        if target_domain:
            row = conn.execute(
                "SELECT payload_json FROM snapshots WHERE target_domain = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (target_domain.lower(),),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT payload_json FROM snapshots ORDER BY created_at DESC, rowid DESC LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return ScanSnapshot.model_validate_json(row["payload_json"])


def get_previous_snapshot(target_domain: str, exclude_id: str) -> Optional[ScanSnapshot]:
    if is_aws_storage_enabled():
        return aws_get_previous_snapshot(target_domain=target_domain, exclude_id=exclude_id)
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT payload_json FROM snapshots
            WHERE target_domain = ? AND snapshot_id != ?
            ORDER BY created_at DESC, rowid DESC LIMIT 1
            """,
            (target_domain.lower(), exclude_id),
        ).fetchone()
        if not row:
            return None
        return ScanSnapshot.model_validate_json(row["payload_json"])


def get_snapshot_by_id(snapshot_id: str) -> Optional[ScanSnapshot]:
    if is_aws_storage_enabled():
        return aws_get_snapshot_by_id(snapshot_id)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT payload_json FROM snapshots WHERE snapshot_id = ? LIMIT 1",
            (snapshot_id,),
        ).fetchone()
        if not row:
            return None
        return ScanSnapshot.model_validate_json(row["payload_json"])


def list_snapshots(target_domain: Optional[str] = None, limit: int = 20) -> List[Dict[str, Any]]:
    if is_aws_storage_enabled():
        return aws_list_snapshots(target_domain=target_domain, limit=limit)
    with get_conn() as conn:
        if target_domain:
            rows = conn.execute(
                "SELECT snapshot_id, target_domain, mode, created_at, payload_json FROM snapshots WHERE target_domain = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (target_domain.lower(), limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT snapshot_id, target_domain, mode, created_at, payload_json FROM snapshots ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            payload = json.loads(r["payload_json"])
            out.append(
                {
                    "snapshot_id": r["snapshot_id"],
                    "target_domain": r["target_domain"],
                    "mode": r["mode"],
                    "created_at": r["created_at"],
                    "summary": payload.get("summary", {}),
                }
            )
        return out


def save_uploaded_sbom(
    target_domain: str,
    filename: str,
    fmt: str,
    packages: List[Dict[str, Any]],
    target_host: str = "",
) -> None:
    dom = target_domain.lower()
    host = target_host.strip().lower()
    with get_conn() as conn:
        # Upsert semantics: avoid duplicate rows when re-uploading the same SBOM file for the same host
        conn.execute(
            "DELETE FROM uploaded_sboms WHERE target_domain = ? AND target_host = ? AND filename = ?",
            (dom, host, filename),
        )
        conn.execute(
            """
            INSERT INTO uploaded_sboms (target_domain, target_host, filename, format, packages_json, uploaded_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (dom, host, filename, fmt, json.dumps(packages), utc_now_iso()),
        )
        conn.commit()


def get_uploaded_sboms(target_domain: str) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, target_host, filename, format, packages_json, uploaded_at FROM uploaded_sboms WHERE target_domain = ? ORDER BY id ASC",
            (target_domain.lower(),),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "target_host": r["target_host"] if "target_host" in r.keys() else "",
                "filename": r["filename"],
                "format": r["format"],
                "packages": json.loads(r["packages_json"]),
                "uploaded_at": r["uploaded_at"],
            }
            for r in rows
        ]


def delete_uploaded_sbom(sbom_id: int) -> Optional[str]:
    with get_conn() as conn:
        row = conn.execute("SELECT target_domain FROM uploaded_sboms WHERE id = ?", (sbom_id,)).fetchone()
        if not row:
            return None
        dom = row["target_domain"]
        conn.execute("DELETE FROM uploaded_sboms WHERE id = ?", (sbom_id,))
        conn.commit()
        return dom


def get_cached_nvd_cves(cache_key: str, ttl_seconds: int, now_ts: Optional[float] = None) -> Optional[List[Dict[str, Any]]]:
    """Return cached NVD CVE records if present and strictly within TTL, else None."""
    now = now_ts if now_ts is not None else time.time()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT payload_json, fetched_at FROM nvd_cpe_cache WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
        if not row:
            return None
        if (now - float(row["fetched_at"])) > max(0, ttl_seconds):
            return None
        try:
            data = json.loads(row["payload_json"])
            return data if isinstance(data, list) else None
        except Exception:
            return None


def save_cached_nvd_cves(
    cache_key: str,
    cpe_uri: str,
    cves: List[Dict[str, Any]],
    now_ts: Optional[float] = None,
) -> None:
    """Upsert NVD lookup response for a specific CPE string into SQLite cache."""
    now = now_ts if now_ts is not None else time.time()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO nvd_cpe_cache (cache_key, cpe_uri, payload_json, fetched_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                cpe_uri=excluded.cpe_uri,
                payload_json=excluded.payload_json,
                fetched_at=excluded.fetched_at
            """,
            (cache_key, cpe_uri, json.dumps(cves), now),
        )
        conn.commit()


def get_cached_asn(ip: str, ttl_seconds: int, now_ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Return cached ASN/network-owner payload for an IP if strictly within TTL."""
    now = now_ts if now_ts is not None else time.time()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT payload_json, fetched_at FROM asn_cache WHERE ip = ?",
            (ip.strip(),),
        ).fetchone()
        if not row:
            return None
        if (now - float(row["fetched_at"])) > max(0, ttl_seconds):
            return None
        try:
            data = json.loads(row["payload_json"])
            return data if isinstance(data, dict) else None
        except Exception:
            return None


def save_cached_asn(ip: str, payload: Dict[str, Any], now_ts: Optional[float] = None) -> None:
    """Upsert ASN/network-owner lookup metadata for an IP into SQLite cache."""
    now = now_ts if now_ts is not None else time.time()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO asn_cache (ip, payload_json, fetched_at)
            VALUES (?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                payload_json=excluded.payload_json,
                fetched_at=excluded.fetched_at
            """,
            (ip.strip(), json.dumps(payload), now),
        )
        conn.commit()
