"""
FluxGuard — Database layer
Handles schema creation and all read/write helpers.
"""

import sqlite3
import logging
from contextlib import contextmanager
from datetime import datetime
from config import DB_PATH

logger = logging.getLogger("fluxguard.db")


# ─── Connection helper ─────────────────────────────────────────────────────────

@contextmanager
def get_conn():
    """Context-managed SQLite connection with WAL mode for concurrency."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ─── Schema ────────────────────────────────────────────────────────────────────

SCHEMA = """
-- Domains being monitored
CREATE TABLE IF NOT EXISTS domains (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain          TEXT    NOT NULL UNIQUE,
    source          TEXT    NOT NULL DEFAULT 'manual',   -- manual | openphish | phishtank
    priority        TEXT    NOT NULL DEFAULT 'standard', -- standard | high | passive
    added_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    last_checked    TEXT,
    enabled         INTEGER NOT NULL DEFAULT 1,
    notes           TEXT
);

-- Every DNS resolution result is stored here
CREATE TABLE IF NOT EXISTS dns_records (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id   INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    queried_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    resolver    TEXT,
    record_type TEXT    NOT NULL DEFAULT 'A',
    ip_address  TEXT    NOT NULL,
    ttl         INTEGER,
    asn         TEXT,
    asn_org     TEXT,
    country     TEXT,
    city        TEXT
);

-- Computed risk snapshot per domain per analysis run
CREATE TABLE IF NOT EXISTS risk_scores (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id           INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    scored_at           TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    score               INTEGER NOT NULL,
    severity            TEXT    NOT NULL,  -- critical | high | medium | low
    unique_ips_1h       INTEGER DEFAULT 0,
    avg_ttl             INTEGER DEFAULT 0,
    country_count       INTEGER DEFAULT 0,
    vt_detections       INTEGER DEFAULT 0,
    vt_total            INTEGER DEFAULT 0,
    abuseipdb_score     INTEGER DEFAULT 0,
    feed_matched        INTEGER DEFAULT 0,
    is_fast_flux        INTEGER DEFAULT 0
);

-- One row per distinct IP seen, enriched with reputation data
CREATE TABLE IF NOT EXISTS ip_reputation (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address      TEXT    NOT NULL UNIQUE,
    country         TEXT,
    asn             TEXT,
    asn_org         TEXT,
    abuseipdb_score INTEGER DEFAULT 0,
    vt_detections   INTEGER DEFAULT 0,
    vt_total        INTEGER DEFAULT 0,
    last_checked    TEXT,
    is_malicious    INTEGER DEFAULT 0
);

-- Generated alerts
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id   INTEGER REFERENCES domains(id) ON DELETE CASCADE,
    created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    severity    TEXT    NOT NULL,
    alert_type  TEXT    NOT NULL,  -- flux_detected | high_rotation | geo_spread | vt_hit | feed_match
    message     TEXT    NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
);

-- Phishing feed cache
CREATE TABLE IF NOT EXISTS feed_domains (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    domain      TEXT    NOT NULL,
    feed_source TEXT    NOT NULL,  -- openphish | phishtank
    fetched_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    url         TEXT
);
CREATE INDEX IF NOT EXISTS idx_feed_domain ON feed_domains(domain);

-- Indexes for common queries
CREATE INDEX IF NOT EXISTS idx_dns_domain_time ON dns_records(domain_id, queried_at);
CREATE INDEX IF NOT EXISTS idx_risk_domain_time ON risk_scores(domain_id, scored_at);
CREATE INDEX IF NOT EXISTS idx_alerts_domain    ON alerts(domain_id, created_at);
"""


def init_db():
    """Create all tables and indexes if they don't exist yet."""
    import os
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with get_conn() as conn:
        conn.executescript(SCHEMA)
    logger.info("Database initialised at %s", DB_PATH)


# ─── Domain helpers ────────────────────────────────────────────────────────────

def add_domain(domain: str, source: str = "manual", priority: str = "standard", notes: str = "") -> int | None:
    """Insert a domain; return its id, or None if it already exists."""
    try:
        with get_conn() as conn:
            cur = conn.execute(
                "INSERT INTO domains (domain, source, priority, notes) VALUES (?,?,?,?)",
                (domain.lower().strip(), source, priority, notes),
            )
            return cur.lastrowid
    except sqlite3.IntegrityError:
        logger.warning("Domain already exists: %s", domain)
        return None


def get_all_domains(enabled_only: bool = True) -> list[dict]:
    with get_conn() as conn:
        q = "SELECT * FROM domains"
        if enabled_only:
            q += " WHERE enabled=1"
        q += " ORDER BY added_at DESC"
        return [dict(r) for r in conn.execute(q)]


def get_domain_by_id(domain_id: int) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM domains WHERE id=?", (domain_id,)).fetchone()
        return dict(row) if row else None


def set_domain_last_checked(domain_id: int):
    with get_conn() as conn:
        conn.execute(
            "UPDATE domains SET last_checked=? WHERE id=?",
            (datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'), domain_id),
        )


def delete_domain(domain_id: int):
    with get_conn() as conn:
        conn.execute("DELETE FROM domains WHERE id=?", (domain_id,))


# ─── DNS record helpers ────────────────────────────────────────────────────────

def insert_dns_record(domain_id: int, ip: str, ttl: int, resolver: str,
                      record_type: str = "A", asn: str = "", asn_org: str = "",
                      country: str = "", city: str = ""):
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO dns_records
               (domain_id, resolver, record_type, ip_address, ttl, asn, asn_org, country, city)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (domain_id, resolver, record_type, ip, ttl, asn, asn_org, country, city),
        )


def get_recent_ips(domain_id: int, hours: int = 1) -> list[dict]:
    """Return distinct IPs seen in the last `hours` hours for a domain."""
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT DISTINCT ip_address, country, asn_org, MIN(ttl) as ttl
               FROM dns_records
               WHERE domain_id=?
                 AND queried_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?)
               GROUP BY ip_address""",
            (domain_id, f"-{hours} hours"),
        ).fetchall()
        return [dict(r) for r in rows]


def get_dns_history(domain_id: int, limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM dns_records WHERE domain_id=? ORDER BY queried_at DESC LIMIT ?",
            (domain_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]


# ─── Risk score helpers ────────────────────────────────────────────────────────

def insert_risk_score(domain_id: int, score: int, severity: str,
                      unique_ips: int, avg_ttl: int, country_count: int,
                      vt_det: int, vt_total: int, abuse_score: int,
                      feed_matched: bool, is_flux: bool):
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO risk_scores
               (domain_id, score, severity, unique_ips_1h, avg_ttl, country_count,
                vt_detections, vt_total, abuseipdb_score, feed_matched, is_fast_flux)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (domain_id, score, severity, unique_ips, avg_ttl, country_count,
             vt_det, vt_total, abuse_score, int(feed_matched), int(is_flux)),
        )


def get_latest_risk(domain_id: int) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM risk_scores WHERE domain_id=? ORDER BY scored_at DESC LIMIT 1",
            (domain_id,),
        ).fetchone()
        return dict(row) if row else None


def get_risk_history(domain_id: int, limit: int = 48) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT scored_at, score, severity, unique_ips_1h, avg_ttl FROM risk_scores "
            "WHERE domain_id=? ORDER BY scored_at DESC LIMIT ?",
            (domain_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]


# ─── Alert helpers ─────────────────────────────────────────────────────────────

def insert_alert(domain_id: int | None, severity: str, alert_type: str, message: str):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO alerts (domain_id, severity, alert_type, message) VALUES (?,?,?,?)",
            (domain_id, severity, alert_type, message),
        )


def get_alerts(limit: int = 50, unacknowledged_only: bool = False) -> list[dict]:
    with get_conn() as conn:
        q = """SELECT a.*, d.domain as domain_name
               FROM alerts a LEFT JOIN domains d ON a.domain_id=d.id"""
        if unacknowledged_only:
            q += " WHERE a.acknowledged=0"
        q += " ORDER BY a.created_at DESC LIMIT ?"
        return [dict(r) for r in conn.execute(q, (limit,))]


def acknowledge_alert(alert_id: int):
    with get_conn() as conn:
        conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))


# ─── IP reputation helpers ─────────────────────────────────────────────────────

def upsert_ip_reputation(ip: str, country: str = "", asn: str = "", asn_org: str = "",
                         abuse_score: int = 0, vt_det: int = 0, vt_total: int = 0):
    is_malicious = 1 if (abuse_score > 50 or vt_det > 5) else 0
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO ip_reputation
               (ip_address, country, asn, asn_org, abuseipdb_score, vt_detections, vt_total, last_checked, is_malicious)
               VALUES (?,?,?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),?)
               ON CONFLICT(ip_address) DO UPDATE SET
                 country=excluded.country, asn=excluded.asn, asn_org=excluded.asn_org,
                 abuseipdb_score=excluded.abuseipdb_score, vt_detections=excluded.vt_detections,
                 vt_total=excluded.vt_total, last_checked=excluded.last_checked,
                 is_malicious=excluded.is_malicious""",
            (ip, country, asn, asn_org, abuse_score, vt_det, vt_total, is_malicious),
        )


def get_ip_reputation(ip: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM ip_reputation WHERE ip_address=?", (ip,)).fetchone()
        return dict(row) if row else None


# ─── Feed helpers ──────────────────────────────────────────────────────────────

def bulk_insert_feed_domains(entries: list[tuple[str, str, str]]):
    """entries: list of (domain, feed_source, url)"""
    with get_conn() as conn:
        conn.executemany(
            "INSERT INTO feed_domains (domain, feed_source, url) VALUES (?,?,?)",
            entries,
        )


def is_domain_in_feed(domain: str) -> bool:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT 1 FROM feed_domains WHERE domain=? LIMIT 1", (domain,)
        ).fetchone()
        return row is not None


def get_ip_rotation_timeseries(domain_id: int, hours: int = 24, bucket_minutes: int = 30) -> list[dict]:
    """
    Return time-bucketed unique IP counts for a domain.
    Each row: {bucket, unique_ips, avg_ttl, country_count}
    Used for the DNS rotation chart.
    """
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT
                strftime('%Y-%m-%dT%H:', queried_at) ||
                printf('%02d', (CAST(strftime('%M', queried_at) AS INTEGER) / :bkt) * :bkt)
                || ':00' AS bucket,
                COUNT(DISTINCT ip_address)  AS unique_ips,
                AVG(ttl)                    AS avg_ttl,
                COUNT(DISTINCT country)     AS country_count
            FROM dns_records
             WHERE domain_id = :did
               AND queried_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', :since)
            GROUP BY bucket
            ORDER BY bucket ASC
            """,
            {"did": domain_id, "bkt": bucket_minutes, "since": f"-{hours} hours"},
        ).fetchall()
        return [dict(r) for r in rows]


def get_top_domains_by_rotation(limit: int = 10) -> list[dict]:
    """Return domains sorted by unique IPs seen in last hour — for the chart overview."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT d.id, d.domain, d.source,
                   rs.unique_ips_1h, rs.avg_ttl, rs.score, rs.severity, rs.is_fast_flux
            FROM domains d
            JOIN risk_scores rs ON rs.domain_id = d.id
            WHERE rs.scored_at = (
                SELECT MAX(scored_at) FROM risk_scores WHERE domain_id = d.id
            )
            AND d.enabled = 1
            ORDER BY rs.unique_ips_1h DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_geo_distribution(hours: int = 2) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT country, COUNT(DISTINCT domain_id) as domain_count, COUNT(ip_address) as ip_count
               FROM dns_records
               WHERE queried_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?) AND country IS NOT NULL AND country != ''
               GROUP BY country
               ORDER BY ip_count DESC""",
            (f"-{hours} hours",),
        ).fetchall()
        return [dict(r) for r in rows]


def get_all_recent_ips(hours: int = 1, limit: int = 20) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT DISTINCT r.ip_address, r.country, r.asn_org, r.ttl, d.domain
               FROM dns_records r
               JOIN domains d ON r.domain_id = d.id
               WHERE r.queried_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?)
               ORDER BY r.queried_at DESC
               LIMIT ?""",
            (f"-{hours} hours", limit),
        ).fetchall()
        return [dict(r) for r in rows]


def get_dashboard_summary() -> dict:
    """Aggregate stats for the API dashboard endpoint."""
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM domains WHERE enabled=1").fetchone()[0]
        critical = conn.execute(
            """SELECT COUNT(DISTINCT domain_id) FROM risk_scores rs
               WHERE severity='critical'
               AND scored_at=(SELECT MAX(scored_at) FROM risk_scores WHERE domain_id=rs.domain_id)"""
        ).fetchone()[0]
        low_ttl = conn.execute(
            """SELECT COUNT(DISTINCT domain_id) FROM risk_scores rs
               WHERE avg_ttl < 300 AND avg_ttl > 0
               AND scored_at=(SELECT MAX(scored_at) FROM risk_scores WHERE domain_id=rs.domain_id)"""
        ).fetchone()[0]
        flux_confirmed = conn.execute(
            """SELECT COUNT(DISTINCT domain_id) FROM risk_scores rs
               WHERE is_fast_flux=1
               AND scored_at=(SELECT MAX(scored_at) FROM risk_scores WHERE domain_id=rs.domain_id)"""
        ).fetchone()[0]
        unacked_alerts = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE acknowledged=0"
        ).fetchone()[0]
        return {
            "total_monitored": total,
            "critical_threats": critical,
            "flux_confirmed": flux_confirmed,
            "low_ttl_domains": low_ttl,
            "unacknowledged_alerts": unacked_alerts,
        }
