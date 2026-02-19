"""
database.py — Data Layer Module
=================================
Handles all SQLite database operations for the Mini SIEM system:
- Table creation (logs, alerts, metrics)
- CRUD operations with parameterized queries
- Duplicate detection using log hashing
"""

import sqlite3
import logging
from datetime import datetime
from contextlib import contextmanager

from backend.config import DATABASE_PATH
from backend.utils import hash_log

logger = logging.getLogger('mini_siem.database')


# ---------------------------------------------------------------------------
# Database Connection
# ---------------------------------------------------------------------------

@contextmanager
def get_db_connection():
    """
    Context manager for SQLite database connections.
    Ensures connections are properly closed after use.

    Usage:
        with get_db_connection() as conn:
            cursor = conn.execute("SELECT ...")
    """
    conn = None
    try:
        conn = sqlite3.connect(DATABASE_PATH)
        conn.row_factory = sqlite3.Row  # Return rows as dictionaries
        conn.execute("PRAGMA journal_mode=WAL")  # Better concurrent access
        yield conn
    except sqlite3.IntegrityError:
        # Let IntegrityError propagate to caller (used for deduplication)
        raise
    except sqlite3.Error as e:
        logger.error(f"Database connection error: {e}")
        raise
    finally:
        if conn:
            conn.close()


# ---------------------------------------------------------------------------
# Table Initialization
# ---------------------------------------------------------------------------

def init_database():
    """
    Create all required tables if they do not already exist.
    Called once at application startup.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()

        # Logs table — stores all collected and parsed log entries
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS logs (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT NOT NULL,
                source_ip   TEXT,
                username    TEXT,
                event_type  TEXT NOT NULL,
                raw_log     TEXT NOT NULL,
                log_hash    TEXT UNIQUE,
                created_at  TEXT DEFAULT (datetime('now'))
            )
        ''')

        # Alerts table — stores generated security alerts
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_type  TEXT NOT NULL,
                severity    TEXT NOT NULL,
                source_ip   TEXT,
                timestamp   TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at  TEXT DEFAULT (datetime('now'))
            )
        ''')

        # Metrics table — stores dashboard summary metrics
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS metrics (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                total_logs    INTEGER DEFAULT 0,
                total_alerts  INTEGER DEFAULT 0,
                last_updated  TEXT DEFAULT (datetime('now'))
            )
        ''')

        # Insert initial metrics row if table is empty
        cursor.execute('SELECT COUNT(*) FROM metrics')
        if cursor.fetchone()[0] == 0:
            cursor.execute(
                'INSERT INTO metrics (total_logs, total_alerts) VALUES (0, 0)'
            )

        conn.commit()
        logger.info("Database initialized successfully.")


# ---------------------------------------------------------------------------
# Log Operations
# ---------------------------------------------------------------------------

def insert_log(log_entry):
    """
    Insert a parsed log entry into the database.
    Skips duplicates by checking the SHA-256 hash of the raw log.

    Args:
        log_entry: Dictionary with keys: timestamp, source_ip, username,
                   event_type, raw_log.

    Returns:
        True if inserted, False if duplicate or error.
    """
    try:
        log_hash_value = hash_log(log_entry.get('raw_log', ''))

        with get_db_connection() as conn:
            conn.execute(
                '''INSERT INTO logs (timestamp, source_ip, username,
                   event_type, raw_log, log_hash)
                   VALUES (?, ?, ?, ?, ?, ?)''',
                (
                    log_entry.get('timestamp', ''),
                    log_entry.get('source_ip', ''),
                    log_entry.get('username', ''),
                    log_entry.get('event_type', ''),
                    log_entry.get('raw_log', ''),
                    log_hash_value
                )
            )
            conn.commit()
            return True

    except sqlite3.IntegrityError:
        # Duplicate log — hash already exists
        logger.debug(f"Duplicate log skipped: {log_entry.get('raw_log', '')[:60]}")
        return False
    except sqlite3.Error as e:
        logger.error(f"Error inserting log: {e}")
        return False


def get_logs(limit=100):
    """
    Retrieve the most recent log entries.

    Args:
        limit: Maximum number of logs to return (default 100).

    Returns:
        List of log dictionaries.
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.execute(
                'SELECT * FROM logs ORDER BY id DESC LIMIT ?', (limit,)
            )
            return [dict(row) for row in cursor.fetchall()]
    except sqlite3.Error as e:
        logger.error(f"Error fetching logs: {e}")
        return []


def get_logs_for_detection():
    """
    Retrieve logs relevant for detection engine analysis.

    Returns:
        List of log dictionaries with timestamp, source_ip, username, event_type.
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.execute(
                '''SELECT id, timestamp, source_ip, username, event_type
                   FROM logs ORDER BY timestamp DESC'''
            )
            return [dict(row) for row in cursor.fetchall()]
    except sqlite3.Error as e:
        logger.error(f"Error fetching logs for detection: {e}")
        return []


def get_total_logs():
    """Return the total number of logs in the database."""
    try:
        with get_db_connection() as conn:
            cursor = conn.execute('SELECT COUNT(*) FROM logs')
            return cursor.fetchone()[0]
    except sqlite3.Error as e:
        logger.error(f"Error counting logs: {e}")
        return 0


# ---------------------------------------------------------------------------
# Alert Operations
# ---------------------------------------------------------------------------

def insert_alert(alert_entry):
    """
    Insert a new alert into the database.

    Args:
        alert_entry: Dictionary with keys: alert_type, severity, source_ip,
                     timestamp, description.

    Returns:
        True if inserted, False on error.
    """
    try:
        with get_db_connection() as conn:
            conn.execute(
                '''INSERT INTO alerts (alert_type, severity, source_ip,
                   timestamp, description)
                   VALUES (?, ?, ?, ?, ?)''',
                (
                    alert_entry.get('alert_type', ''),
                    alert_entry.get('severity', ''),
                    alert_entry.get('source_ip', ''),
                    alert_entry.get('timestamp', ''),
                    alert_entry.get('description', '')
                )
            )
            conn.commit()
            return True
    except sqlite3.Error as e:
        logger.error(f"Error inserting alert: {e}")
        return False


def get_alerts(limit=100):
    """
    Retrieve the most recent alerts.

    Args:
        limit: Maximum number of alerts to return.

    Returns:
        List of alert dictionaries.
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.execute(
                'SELECT * FROM alerts ORDER BY id DESC LIMIT ?', (limit,)
            )
            return [dict(row) for row in cursor.fetchall()]
    except sqlite3.Error as e:
        logger.error(f"Error fetching alerts: {e}")
        return []


def get_total_alerts():
    """Return the total number of alerts in the database."""
    try:
        with get_db_connection() as conn:
            cursor = conn.execute('SELECT COUNT(*) FROM alerts')
            return cursor.fetchone()[0]
    except sqlite3.Error as e:
        logger.error(f"Error counting alerts: {e}")
        return 0


def get_alerts_by_severity():
    """
    Get count of alerts grouped by severity level.

    Returns:
        Dictionary like {'HIGH': 5, 'MEDIUM': 3, 'LOW': 2}.
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.execute(
                '''SELECT severity, COUNT(*) as count
                   FROM alerts GROUP BY severity'''
            )
            return {row['severity']: row['count'] for row in cursor.fetchall()}
    except sqlite3.Error as e:
        logger.error(f"Error fetching alerts by severity: {e}")
        return {}


def get_top_attacking_ips(limit=5):
    """
    Get the IP addresses that appear most frequently in alerts.

    Args:
        limit: Number of top IPs to return.

    Returns:
        List of tuples (ip, count).
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.execute(
                '''SELECT source_ip, COUNT(*) as count
                   FROM alerts
                   WHERE source_ip IS NOT NULL AND source_ip != ''
                   GROUP BY source_ip
                   ORDER BY count DESC
                   LIMIT ?''',
                (limit,)
            )
            return [(row['source_ip'], row['count']) for row in cursor.fetchall()]
    except sqlite3.Error as e:
        logger.error(f"Error fetching top attacking IPs: {e}")
        return []


def alert_exists(alert_type, source_ip):
    """
    Check if an alert with the given type and IP already exists
    (to prevent duplicate alerts in the same detection run).

    Returns:
        True if a matching alert exists, False otherwise.
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.execute(
                '''SELECT COUNT(*) FROM alerts
                   WHERE alert_type = ? AND source_ip = ?''',
                (alert_type, source_ip)
            )
            return cursor.fetchone()[0] > 0
    except sqlite3.Error as e:
        logger.error(f"Error checking alert existence: {e}")
        return False


# ---------------------------------------------------------------------------
# Metrics Operations
# ---------------------------------------------------------------------------

def update_metrics():
    """
    Recalculate and update the metrics table with current totals.
    """
    try:
        total_logs = get_total_logs()
        total_alerts = get_total_alerts()
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        with get_db_connection() as conn:
            conn.execute(
                '''UPDATE metrics
                   SET total_logs = ?, total_alerts = ?, last_updated = ?
                   WHERE id = 1''',
                (total_logs, total_alerts, now)
            )
            conn.commit()
            logger.info(f"Metrics updated: {total_logs} logs, {total_alerts} alerts")
    except sqlite3.Error as e:
        logger.error(f"Error updating metrics: {e}")


def get_metrics():
    """
    Retrieve the current metrics.

    Returns:
        Dictionary with total_logs, total_alerts, last_updated.
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.execute('SELECT * FROM metrics WHERE id = 1')
            row = cursor.fetchone()
            if row:
                return dict(row)
            return {'total_logs': 0, 'total_alerts': 0, 'last_updated': 'N/A'}
    except sqlite3.Error as e:
        logger.error(f"Error fetching metrics: {e}")
        return {'total_logs': 0, 'total_alerts': 0, 'last_updated': 'N/A'}
