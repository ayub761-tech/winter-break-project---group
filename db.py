import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

DB_PATH = Path("phishing.db")


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                gmail_msg_id TEXT NOT NULL,
                account_email TEXT NOT NULL,
                sender TEXT,
                subject TEXT,
                email_date TEXT,
                has_attachment INTEGER DEFAULT 0,
                url_count INTEGER DEFAULT 0,
                suspicious_url_count INTEGER DEFAULT 0,
                domains_json TEXT DEFAULT '[]',
                urls_json TEXT DEFAULT '[]',
                reasons_json TEXT DEFAULT '[]',
                risk_score INTEGER DEFAULT 0,
                risk_level TEXT DEFAULT 'Low/Safe',
                classification TEXT DEFAULT 'Safe',
                scanned_at TEXT DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(gmail_msg_id, account_email)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vt_lookups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator TEXT UNIQUE NOT NULL,
                malicious INTEGER DEFAULT 0,
                suspicious INTEGER DEFAULT 0,
                harmless INTEGER DEFAULT 0,
                undetected INTEGER DEFAULT 0,
                checked_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()


def email_exists(gmail_msg_id: str, account_email: str, db_path: Path = DB_PATH) -> bool:
    with get_connection(db_path) as conn:
        cur = conn.execute(
            "SELECT 1 FROM emails WHERE gmail_msg_id = ? AND account_email = ?",
            (gmail_msg_id, account_email),
        )
        return cur.fetchone() is not None


def insert_email_record(record: Dict[str, Any], db_path: Path = DB_PATH) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO emails (
                gmail_msg_id, account_email, sender, subject, email_date,
                has_attachment, url_count, suspicious_url_count,
                domains_json, urls_json, reasons_json,
                risk_score, risk_level, classification
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["gmail_msg_id"],
                record["account_email"],
                record["sender"],
                record["subject"],
                record["email_date"],
                int(record["has_attachment"]),
                record["url_count"],
                record["suspicious_url_count"],
                record["domains_json"],
                record["urls_json"],
                record["reasons_json"],
                record["risk_score"],
                record["risk_level"],
                record["classification"],
            ),
        )
        conn.commit()


def fetch_emails(
    account_filter: Optional[str] = None,
    risk_level: Optional[str] = None,
    db_path: Path = DB_PATH,
) -> List[Dict[str, Any]]:
    query = "SELECT * FROM emails WHERE 1=1"
    params: List[Any] = []

    if account_filter and account_filter != "All Accounts":
        query += " AND account_email = ?"
        params.append(account_filter)

    if risk_level and risk_level != "All":
        query += " AND risk_level = ?"
        params.append(risk_level)

    query += " ORDER BY risk_score DESC, id DESC"

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def save_vt_result(indicator: str, stats: Dict[str, int], db_path: Path = DB_PATH) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO vt_lookups (indicator, malicious, suspicious, harmless, undetected)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(indicator) DO UPDATE SET
                malicious = excluded.malicious,
                suspicious = excluded.suspicious,
                harmless = excluded.harmless,
                undetected = excluded.undetected,
                checked_at = CURRENT_TIMESTAMP
            """,
            (
                indicator,
                stats.get("malicious", 0),
                stats.get("suspicious", 0),
                stats.get("harmless", 0),
                stats.get("undetected", 0),
            ),
        )
        conn.commit()
