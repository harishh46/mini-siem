"""
detector.py — Detection Engine Module
=======================================
Implements rule-based detection logic to identify suspicious activity
from collected logs. Queries the database and generates alerts.

Detection Rules:
    1. Brute Force — 5+ failed logins from same IP within 2 minutes
    2. Port Scan   — 10+ distinct ports from same IP within 60 seconds
    3. Suspicious Login Time — login events between 00:00 and 04:00
"""

import logging
from datetime import datetime, timedelta
from collections import defaultdict

from backend.config import (
    BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW_SECONDS,
    PORT_SCAN_THRESHOLD, PORT_SCAN_WINDOW_SECONDS,
    SUSPICIOUS_HOUR_START, SUSPICIOUS_HOUR_END
)
from backend.database import get_logs_for_detection, alert_exists
from backend.alert_manager import create_alert

logger = logging.getLogger('mini_siem.detector')


def _parse_timestamp(ts_str):
    """
    Parse a timestamp string into a datetime object.
    Handles multiple formats.
    """
    formats = [
        '%Y-%m-%d %H:%M:%S',
        '%b %d %H:%M:%S',
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(ts_str.strip(), fmt)
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now().year)
            return dt
        except ValueError:
            continue
    return None


# ---------------------------------------------------------------------------
# Rule 1: Brute Force Detection
# ---------------------------------------------------------------------------

def detect_brute_force():
    """
    Detect brute force attacks: 5+ failed logins from the same IP
    within a 2-minute window.

    Algorithm:
        1. Collect all failed_login events grouped by source IP.
        2. For each IP, sort timestamps chronologically.
        3. Use a sliding window to check if N events fall within the threshold.
        4. Generate HIGH severity alert if threshold is met.

    Returns:
        List of alert dictionaries generated.
    """
    logger.info("Running brute force detection...")
    logs = get_logs_for_detection()
    alerts_generated = []

    # Group failed logins by source IP
    ip_attempts = defaultdict(list)
    for log in logs:
        if log.get('event_type') == 'failed_login' and log.get('source_ip'):
            ts = _parse_timestamp(log['timestamp'])
            if ts:
                ip_attempts[log['source_ip']].append(ts)

    # Check each IP for brute force pattern
    window = timedelta(seconds=BRUTE_FORCE_WINDOW_SECONDS)

    for ip, timestamps in ip_attempts.items():
        timestamps.sort()

        # Sliding window: check if any consecutive N timestamps span ≤ window
        for i in range(len(timestamps) - BRUTE_FORCE_THRESHOLD + 1):
            start = timestamps[i]
            end = timestamps[i + BRUTE_FORCE_THRESHOLD - 1]

            if (end - start) <= window:
                # Check for duplicate alert
                if not alert_exists('Brute Force', ip):
                    alert = create_alert(
                        alert_type='Brute Force',
                        severity='HIGH',
                        source_ip=ip,
                        description=(
                            f"Detected {len(timestamps)} failed login attempts "
                            f"from {ip} within {BRUTE_FORCE_WINDOW_SECONDS}s window. "
                            f"Possible brute force attack."
                        )
                    )
                    alerts_generated.append(alert)
                    logger.warning(f"BRUTE FORCE alert: {ip} ({len(timestamps)} attempts)")
                break  # One alert per IP is enough

    logger.info(f"Brute force detection complete. Alerts: {len(alerts_generated)}")
    return alerts_generated


# ---------------------------------------------------------------------------
# Rule 2: Port Scan Detection
# ---------------------------------------------------------------------------

def detect_port_scan():
    """
    Detect port scanning: Same IP connects to 10+ different ports
    within a 60-second window.

    Algorithm:
        1. Collect all connection_port_* events grouped by source IP.
        2. For each IP, extract unique ports and their timestamps.
        3. Check if 10+ distinct ports were accessed within the time window.
        4. Generate MEDIUM severity alert if threshold is met.

    Returns:
        List of alert dictionaries generated.
    """
    logger.info("Running port scan detection...")
    logs = get_logs_for_detection()
    alerts_generated = []

    # Group connection events by source IP
    ip_connections = defaultdict(list)
    for log in logs:
        event = log.get('event_type', '')
        if event.startswith('connection_port_') and log.get('source_ip'):
            ts = _parse_timestamp(log['timestamp'])
            # Extract port number from event type
            port = event.replace('connection_port_', '')
            if ts and port:
                ip_connections[log['source_ip']].append({
                    'timestamp': ts,
                    'port': port
                })

    window = timedelta(seconds=PORT_SCAN_WINDOW_SECONDS)

    for ip, connections in ip_connections.items():
        # Sort by timestamp
        connections.sort(key=lambda c: c['timestamp'])

        # Sliding window approach
        for i in range(len(connections)):
            window_end = connections[i]['timestamp'] + window
            ports_in_window = set()

            for j in range(i, len(connections)):
                if connections[j]['timestamp'] <= window_end:
                    ports_in_window.add(connections[j]['port'])
                else:
                    break

            if len(ports_in_window) >= PORT_SCAN_THRESHOLD:
                if not alert_exists('Port Scan', ip):
                    alert = create_alert(
                        alert_type='Port Scan',
                        severity='MEDIUM',
                        source_ip=ip,
                        description=(
                            f"Detected {len(ports_in_window)} distinct port connections "
                            f"from {ip} within {PORT_SCAN_WINDOW_SECONDS}s window. "
                            f"Ports: {', '.join(sorted(ports_in_window))}. "
                            f"Possible port scan."
                        )
                    )
                    alerts_generated.append(alert)
                    logger.warning(f"PORT SCAN alert: {ip} ({len(ports_in_window)} ports)")
                break  # One alert per IP

    logger.info(f"Port scan detection complete. Alerts: {len(alerts_generated)}")
    return alerts_generated


# ---------------------------------------------------------------------------
# Rule 3: Suspicious Login Time Detection
# ---------------------------------------------------------------------------

def detect_suspicious_login_time():
    """
    Detect logins during suspicious hours (00:00 to 04:00).

    Algorithm:
        1. Collect all successful_login events.
        2. Check if the login timestamp falls between the suspicious hours.
        3. Generate LOW severity alert for each suspicious login.

    Returns:
        List of alert dictionaries generated.
    """
    logger.info("Running suspicious login time detection...")
    logs = get_logs_for_detection()
    alerts_generated = []

    for log in logs:
        if log.get('event_type') == 'successful_login' and log.get('source_ip'):
            ts = _parse_timestamp(log['timestamp'])
            if ts is None:
                continue

            hour = ts.hour
            if SUSPICIOUS_HOUR_START <= hour < SUSPICIOUS_HOUR_END:
                ip = log['source_ip']
                username = log.get('username', 'unknown')

                if not alert_exists('Suspicious Login Time', ip):
                    alert = create_alert(
                        alert_type='Suspicious Login Time',
                        severity='LOW',
                        source_ip=ip,
                        description=(
                            f"User '{username}' logged in from {ip} at "
                            f"{ts.strftime('%H:%M:%S')} (between "
                            f"{SUSPICIOUS_HOUR_START:02d}:00 and "
                            f"{SUSPICIOUS_HOUR_END:02d}:00). "
                            f"Off-hours login detected."
                        )
                    )
                    alerts_generated.append(alert)
                    logger.warning(
                        f"SUSPICIOUS TIME alert: {username}@{ip} at {ts.strftime('%H:%M')}"
                    )

    logger.info(
        f"Suspicious login time detection complete. Alerts: {len(alerts_generated)}"
    )
    return alerts_generated


# ---------------------------------------------------------------------------
# Run All Detections
# ---------------------------------------------------------------------------

def run_all_detections():
    """
    Execute all detection rules in sequence.

    Returns:
        Combined list of all alerts generated across all rules.
    """
    logger.info("=" * 50)
    logger.info("Starting detection engine — running all rules")
    logger.info("=" * 50)

    all_alerts = []
    all_alerts.extend(detect_brute_force())
    all_alerts.extend(detect_port_scan())
    all_alerts.extend(detect_suspicious_login_time())

    logger.info(
        f"Detection engine complete. Total new alerts: {len(all_alerts)}"
    )
    return all_alerts
