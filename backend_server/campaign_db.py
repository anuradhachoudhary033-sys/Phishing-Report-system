"""
SOAR Backend — Campaign & Quarantine Tracking Database

Uses SQLite via aiosqlite for persistent campaign frequency counts and
per-user quarantined threats. All queries are strictly scoped by user_email.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import aiosqlite

from config import DB_PATH, CAMPAIGN_REPORT_THRESHOLD

logger = logging.getLogger("soar.campaign")

_DB_INITIALIZED = False


async def _ensure_db():
    """Create tables if needed and safely migrate legacy schemas to include user_email."""
    global _DB_INITIALIZED
    if _DB_INITIALIZED:
        return

    async with aiosqlite.connect(str(DB_PATH)) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS campaign_tracking (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                ip TEXT DEFAULT '',
                user_email TEXT NOT NULL DEFAULT '',
                incident_count INTEGER DEFAULT 1,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                report_generated INTEGER DEFAULT 0,
                UNIQUE(user_email, domain)
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS detonation_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                domain TEXT NOT NULL,
                user_email TEXT NOT NULL DEFAULT '',
                verdict TEXT DEFAULT 'clean',
                confidence REAL DEFAULT 0.0,
                brand_match TEXT,
                screenshot_path TEXT,
                detonated_at TEXT NOT NULL
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS quarantined_threats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_email TEXT NOT NULL,
                msg_id TEXT NOT NULL,
                sender_email TEXT DEFAULT '',
                sender_display TEXT DEFAULT '',
                subject TEXT DEFAULT '',
                snippet TEXT DEFAULT '',
                date TEXT DEFAULT '',
                verdict TEXT DEFAULT 'phishing',
                confidence REAL DEFAULT 0.0,
                threat_count INTEGER DEFAULT 0,
                quarantined_at TEXT NOT NULL,
                restored INTEGER DEFAULT 0,
                UNIQUE(user_email, msg_id)
            )
        """)

        # Safe idempotent migrations for pre-existing campaign.db schemas
        cursor = await db.execute("PRAGMA table_info(campaign_tracking)")
        campaign_cols = {row[1] for row in await cursor.fetchall()}
        if "user_email" not in campaign_cols:
            await db.execute(
                "ALTER TABLE campaign_tracking ADD COLUMN user_email TEXT NOT NULL DEFAULT ''"
            )

        # If legacy campaign_tracking had UNIQUE(domain) without user_email, rebuild with UNIQUE(user_email, domain)
        ddl_cur = await db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='campaign_tracking'"
        )
        ddl_row = await ddl_cur.fetchone()
        ddl_sql = (ddl_row[0] or "").replace(" ", "").lower() if ddl_row else ""
        if "unique(domain)" in ddl_sql and "unique(user_email,domain)" not in ddl_sql:
            await db.execute("""
                CREATE TABLE campaign_tracking_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL,
                    ip TEXT DEFAULT '',
                    user_email TEXT NOT NULL DEFAULT '',
                    incident_count INTEGER DEFAULT 1,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    report_generated INTEGER DEFAULT 0,
                    UNIQUE(user_email, domain)
                )
            """)
            await db.execute("""
                INSERT OR IGNORE INTO campaign_tracking_new
                (id, domain, ip, user_email, incident_count, first_seen, last_seen, report_generated)
                SELECT id, domain, ip, LOWER(TRIM(COALESCE(user_email, ''))),
                       incident_count, first_seen, last_seen, report_generated
                FROM campaign_tracking
            """)
            await db.execute("DROP TABLE campaign_tracking")
            await db.execute("ALTER TABLE campaign_tracking_new RENAME TO campaign_tracking")

        det_cur = await db.execute("PRAGMA table_info(detonation_log)")
        det_cols = {row[1] for row in await det_cur.fetchall()}
        if "user_email" not in det_cols:
            await db.execute(
                "ALTER TABLE detonation_log ADD COLUMN user_email TEXT NOT NULL DEFAULT ''"
            )

        q_cur = await db.execute("PRAGMA table_info(quarantined_threats)")
        q_cols = {row[1] for row in await q_cur.fetchall()}
        for col_name, col_def in (
            ("sender_display", "TEXT DEFAULT ''"),
            ("snippet", "TEXT DEFAULT ''"),
            ("date", "TEXT DEFAULT ''"),
            ("restored", "INTEGER DEFAULT 0"),
        ):
            if col_name not in q_cols:
                await db.execute(
                    f"ALTER TABLE quarantined_threats ADD COLUMN {col_name} {col_def}"
                )

        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_campaign_user_domain ON campaign_tracking(user_email, domain)"
        )
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_quarantine_user ON quarantined_threats(user_email)"
        )
        await db.commit()

    _DB_INITIALIZED = True
    logger.info("Campaign database initialized at %s", DB_PATH)


async def record_incident(
    domain: str,
    ip: str = "",
    user_email: str = "",
) -> tuple[int, bool]:
    """
    Record a new phishing incident for a domain scoped to user_email.

    Returns (current_count, threshold_crossed).
    """
    await _ensure_db()
    now = datetime.now(timezone.utc).isoformat()
    norm_user = user_email.strip().lower()

    async with aiosqlite.connect(str(DB_PATH)) as db:
        cursor = await db.execute(
            "SELECT id FROM campaign_tracking WHERE LOWER(user_email) = ? AND domain = ?",
            (norm_user, domain),
        )
        existing = await cursor.fetchone()
        if existing:
            await db.execute(
                """
                UPDATE campaign_tracking
                SET incident_count = incident_count + 1,
                    ip = CASE WHEN ? != '' THEN ? ELSE ip END,
                    last_seen = ?
                WHERE id = ?
                """,
                (ip, ip, now, existing[0]),
            )
        else:
            await db.execute(
                """
                INSERT INTO campaign_tracking (domain, ip, user_email, incident_count, first_seen, last_seen)
                VALUES (?, ?, ?, 1, ?, ?)
                """,
                (domain, ip, norm_user, now, now),
            )
        await db.commit()

        cursor = await db.execute(
            "SELECT incident_count, report_generated FROM campaign_tracking "
            "WHERE LOWER(user_email) = ? AND domain = ?",
            (norm_user, domain),
        )
        row = await cursor.fetchone()

        if row:
            count, report_generated = row
            threshold_crossed = (
                count >= CAMPAIGN_REPORT_THRESHOLD
                and not report_generated
            )
            return count, threshold_crossed

    return 1, False


async def mark_report_generated(domain: str, user_email: str = ""):
    """Mark that a CERT-In report has been generated for this user's campaign."""
    await _ensure_db()
    norm_user = user_email.strip().lower()

    async with aiosqlite.connect(str(DB_PATH)) as db:
        await db.execute(
            "UPDATE campaign_tracking SET report_generated = 1 "
            "WHERE LOWER(user_email) = ? AND domain = ?",
            (norm_user, domain),
        )
        await db.commit()

    logger.info("Campaign '%s' (user=%s) marked as report-generated", domain, norm_user)


async def log_detonation(
    url: str,
    domain: str,
    verdict: str,
    confidence: float,
    brand_match: str | None = None,
    screenshot_path: str | None = None,
    user_email: str = "",
):
    """Log a detonation result for forensic aggregation scoped to user_email."""
    await _ensure_db()
    now = datetime.now(timezone.utc).isoformat()
    norm_user = user_email.strip().lower()

    async with aiosqlite.connect(str(DB_PATH)) as db:
        await db.execute("""
            INSERT INTO detonation_log
            (url, domain, user_email, verdict, confidence, brand_match, screenshot_path, detonated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (url, domain, norm_user, verdict, confidence, brand_match, screenshot_path, now))
        await db.commit()


async def get_campaign_stats(domain: str, user_email: str = "") -> dict | None:
    """Get campaign statistics for a specific domain scoped to user_email."""
    await _ensure_db()
    norm_user = user_email.strip().lower()
    if not norm_user:
        return None

    async with aiosqlite.connect(str(DB_PATH)) as db:
        cursor = await db.execute(
            "SELECT id, domain, ip, user_email, incident_count, first_seen, last_seen, report_generated "
            "FROM campaign_tracking WHERE LOWER(user_email) = ? AND domain = ?",
            (norm_user, domain),
        )
        row = await cursor.fetchone()
        if row:
            return {
                "id": row[0],
                "domain": row[1],
                "ip": row[2],
                "user_email": row[3],
                "incident_count": row[4],
                "first_seen": row[5],
                "last_seen": row[6],
                "report_generated": bool(row[7]),
            }
    return None


async def get_all_campaigns(user_email: str = "") -> list[dict]:
    """List tracked campaigns belonging exclusively to user_email."""
    await _ensure_db()
    norm_user = user_email.strip().lower()
    if not norm_user:
        return []

    async with aiosqlite.connect(str(DB_PATH)) as db:
        cursor = await db.execute(
            "SELECT domain, ip, user_email, incident_count, first_seen, last_seen, report_generated "
            "FROM campaign_tracking WHERE LOWER(user_email) = ? ORDER BY incident_count DESC",
            (norm_user,),
        )
        rows = await cursor.fetchall()
        return [
            {
                "domain": r[0],
                "ip": r[1],
                "user_email": r[2],
                "incident_count": r[3],
                "first_seen": r[4],
                "last_seen": r[5],
                "report_generated": bool(r[6]),
            }
            for r in rows
        ]


async def record_quarantined_email(
    user_email: str,
    msg_id: str,
    sender_email: str,
    subject: str,
    verdict: str,
    confidence: float,
    threat_count: int,
    sender_display: str = "",
    snippet: str = "",
    date: str = "",
):
    """Persist a quarantined phishing email strictly under user_email."""
    await _ensure_db()
    norm_user = user_email.strip().lower()
    if not norm_user or not msg_id:
        return
    now = datetime.now(timezone.utc).isoformat()

    async with aiosqlite.connect(str(DB_PATH)) as db:
        await db.execute(
            """
            INSERT INTO quarantined_threats
            (user_email, msg_id, sender_email, sender_display, subject, snippet, date, verdict, confidence, threat_count, quarantined_at, restored)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            ON CONFLICT(user_email, msg_id) DO UPDATE SET
                sender_email = CASE WHEN excluded.sender_email != '' THEN excluded.sender_email ELSE quarantined_threats.sender_email END,
                sender_display = CASE WHEN excluded.sender_display != '' THEN excluded.sender_display ELSE quarantined_threats.sender_display END,
                subject = CASE WHEN excluded.subject != '' THEN excluded.subject ELSE quarantined_threats.subject END,
                snippet = CASE WHEN excluded.snippet != '' THEN excluded.snippet ELSE quarantined_threats.snippet END,
                date = CASE WHEN excluded.date != '' THEN excluded.date ELSE quarantined_threats.date END,
                verdict = excluded.verdict,
                confidence = excluded.confidence,
                threat_count = excluded.threat_count,
                quarantined_at = excluded.quarantined_at,
                restored = quarantined_threats.restored
            """,
            (
                norm_user,
                msg_id,
                sender_email,
                sender_display,
                subject,
                snippet,
                date,
                verdict,
                confidence,
                threat_count,
                now,
            ),
        )
        await db.commit()


async def get_quarantined_emails(user_email: str) -> list[dict]:
    """Return quarantined threats belonging strictly to user_email."""
    await _ensure_db()
    norm_user = user_email.strip().lower()
    if not norm_user:
        return []

    async with aiosqlite.connect(str(DB_PATH)) as db:
        cursor = await db.execute(
            """
            SELECT msg_id, sender_email, COALESCE(sender_display, ''), subject,
                   COALESCE(date, ''), COALESCE(snippet, ''), verdict, confidence,
                   threat_count, quarantined_at
            FROM quarantined_threats
            WHERE LOWER(user_email) = ? AND COALESCE(restored, 0) = 0
            ORDER BY quarantined_at DESC
            """,
            (norm_user,),
        )
        rows = await cursor.fetchall()
        return [
            {
                "msg_id": r[0],
                "sender_email": r[1],
                "sender_display": r[2],
                "subject": r[3],
                "date": r[4] or r[9],
                "snippet": r[5],
                "verdict": r[6],
                "confidence": r[7],
                "threat_count": r[8],
                "quarantined_at": r[9],
                "source_label": "AUTO_BLOCKED",
            }
            for r in rows
        ]


async def restore_quarantined_email(user_email: str, msg_id: str):
    """Mark a quarantined email as user-restored so sync keeps it in Inbox."""
    await _ensure_db()
    norm_user = user_email.strip().lower()
    if not norm_user or not msg_id:
        return
    now = datetime.now(timezone.utc).isoformat()

    async with aiosqlite.connect(str(DB_PATH)) as db:
        await db.execute(
            """
            INSERT INTO quarantined_threats
            (user_email, msg_id, sender_email, sender_display, subject, snippet, date, verdict, confidence, threat_count, quarantined_at, restored)
            VALUES (?, ?, '', '', '', '', '', 'safe', 0.0, 0, ?, 1)
            ON CONFLICT(user_email, msg_id) DO UPDATE SET
                restored = 1
            """,
            (norm_user, msg_id, now),
        )
        await db.commit()


async def get_restored_msg_ids(user_email: str) -> set[str]:
    """Return message IDs explicitly restored to Inbox by user_email."""
    await _ensure_db()
    norm_user = user_email.strip().lower()
    if not norm_user:
        return set()

    async with aiosqlite.connect(str(DB_PATH)) as db:
        cursor = await db.execute(
            """
            SELECT msg_id FROM quarantined_threats
            WHERE LOWER(user_email) = ? AND COALESCE(restored, 0) = 1
            """,
            (norm_user,),
        )
        rows = await cursor.fetchall()
        return {r[0] for r in rows if r[0]}


async def delete_quarantined_email(user_email: str, msg_id: str):
    """Remove a quarantined threat entry for user_email."""
    await _ensure_db()
    norm_user = user_email.strip().lower()
    if not norm_user or not msg_id:
        return

    async with aiosqlite.connect(str(DB_PATH)) as db:
        await db.execute(
            "DELETE FROM quarantined_threats WHERE LOWER(user_email) = ? AND msg_id = ?",
            (norm_user, msg_id),
        )
        await db.commit()
