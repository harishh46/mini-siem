"""
parser.py — Log Parsing Module
================================
Parses raw log lines from Linux and Windows sources into structured
dictionaries using regular expressions.

Each parser returns a dictionary with:
    - timestamp  : Normalized timestamp string
    - source_ip  : IP address of the source
    - username   : Username involved in the event
    - event_type : Categorized event type
    - raw_log    : Original log line
"""

import re
import logging
from backend.utils import format_timestamp

logger = logging.getLogger('mini_siem.parser')


# ---------------------------------------------------------------------------
# Linux SSH Log Parser
# ---------------------------------------------------------------------------

def parse_linux_log(line):
    """
    Parse a Linux sshd auth log line.

    Supported patterns:
      - "Failed password for <user> from <IP> port <port>"
      - "Failed password for invalid user <user> from <IP> port <port>"
      - "Accepted password for <user> from <IP> port <port>"

    Args:
        line: A single line from the Linux auth log.

    Returns:
        Parsed dictionary or None if the line doesn't match any pattern.
    """
    line = line.strip()
    if not line:
        return None

    # -----------------------------------------------------------------------
    # Pattern 1: Failed password (known user)
    # Example: "Feb 19 02:15:01 server sshd[12345]: Failed password for admin
    #           from 192.168.1.100 port 22 ssh2"
    #
    # Breakdown:
    #   ^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})  — Timestamp (e.g. "Feb 19 02:15:01")
    #   \s+\S+\s+sshd\[\d+\]:\s+                 — Hostname + sshd process ID
    #   Failed password for\s+(\S+)               — "Failed password for" + username
    #   \s+from\s+(\d+\.\d+\.\d+\.\d+)            — Source IP address
    #   \s+port\s+(\d+)                            — Port number
    # -----------------------------------------------------------------------
    failed_pattern = (
        r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+'
        r'Failed password for\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)\s+port\s+(\d+)'
    )

    # -----------------------------------------------------------------------
    # Pattern 2: Failed password (invalid user)
    # Example: "Feb 19 10:12:33 server sshd[12362]: Failed password for
    #           invalid user test from 203.0.113.5 port 22 ssh2"
    # -----------------------------------------------------------------------
    invalid_user_pattern = (
        r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+'
        r'Failed password for invalid user\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)\s+port\s+(\d+)'
    )

    # -----------------------------------------------------------------------
    # Pattern 3: Accepted password (successful login)
    # Example: "Feb 19 08:30:15 server sshd[12360]: Accepted password for
    #           john from 172.16.0.10 port 22 ssh2"
    # -----------------------------------------------------------------------
    accepted_pattern = (
        r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+'
        r'Accepted password for\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)\s+port\s+(\d+)'
    )

    # Try invalid user pattern FIRST (it's more specific and overlaps with
    # the general failed pattern)
    match = re.match(invalid_user_pattern, line)
    if match:
        timestamp, username, ip, port = match.groups()
        logger.debug(f"Parsed invalid user login: {username} from {ip}")
        return {
            'timestamp': format_timestamp(timestamp),
            'source_ip': ip,
            'username': username,
            'event_type': 'failed_login',
            'raw_log': line
        }

    # Try general failed password pattern
    match = re.match(failed_pattern, line)
    if match:
        timestamp, username, ip, port = match.groups()
        logger.debug(f"Parsed failed login: {username} from {ip}")
        return {
            'timestamp': format_timestamp(timestamp),
            'source_ip': ip,
            'username': username,
            'event_type': 'failed_login',
            'raw_log': line
        }

    # Try accepted password pattern
    match = re.match(accepted_pattern, line)
    if match:
        timestamp, username, ip, port = match.groups()
        logger.debug(f"Parsed successful login: {username} from {ip}")
        return {
            'timestamp': format_timestamp(timestamp),
            'source_ip': ip,
            'username': username,
            'event_type': 'successful_login',
            'raw_log': line
        }

    logger.debug(f"Unmatched Linux log line: {line[:80]}")
    return None


# ---------------------------------------------------------------------------
# Windows Security Log Parser
# ---------------------------------------------------------------------------

def parse_windows_log(line):
    """
    Parse a Windows Security EventLog line.

    Supported patterns:
      - EventID=4625 (Failed login / RDP)
      - EventID=4624 (Successful login / RDP)
      - Connection lines (port scan simulation)

    Args:
        line: A single line from the Windows log file.

    Returns:
        Parsed dictionary or None if the line doesn't match any pattern.
    """
    line = line.strip()
    if not line:
        return None

    # -----------------------------------------------------------------------
    # Pattern 1: Windows Event 4625 — Failed Login
    # Example: "2026-02-19 02:10:00 EventID=4625 FailureReason=BadPassword
    #           TargetUser=administrator SourceIP=192.168.1.100 Port=3389"
    #
    # Breakdown:
    #   ^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})  — Timestamp
    #   \s+EventID=4625\s+                          — Event ID for logon failure
    #   FailureReason=\S+\s+                        — Failure reason (captured but unused)
    #   TargetUser=(\S+)\s+                         — Target username
    #   SourceIP=(\d+\.\d+\.\d+\.\d+)              — Source IP
    #   \s+Port=(\d+)                               — Port
    # -----------------------------------------------------------------------
    failed_rdp_pattern = (
        r'^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
        r'EventID=4625\s+\S+\s+TargetUser=(\S+)\s+'
        r'SourceIP=(\d+\.\d+\.\d+\.\d+)\s+Port=(\d+)'
    )

    # -----------------------------------------------------------------------
    # Pattern 2: Windows Event 4624 — Successful Login
    # Example: "2026-02-19 08:30:00 EventID=4624 LogonType=10
    #           TargetUser=jsmith SourceIP=172.16.0.10 Port=3389"
    # -----------------------------------------------------------------------
    success_rdp_pattern = (
        r'^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
        r'EventID=4624\s+\S+\s+TargetUser=(\S+)\s+'
        r'SourceIP=(\d+\.\d+\.\d+\.\d+)\s+Port=(\d+)'
    )

    # -----------------------------------------------------------------------
    # Pattern 3: Connection attempt (port scan simulation)
    # Example: "2026-02-19 10:00:00 Connection SourceIP=10.0.0.200 Port=80"
    # -----------------------------------------------------------------------
    connection_pattern = (
        r'^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
        r'Connection\s+SourceIP=(\d+\.\d+\.\d+\.\d+)\s+Port=(\d+)'
    )

    # Try failed RDP login
    match = re.match(failed_rdp_pattern, line)
    if match:
        timestamp, username, ip, port = match.groups()
        logger.debug(f"Parsed Windows failed login: {username} from {ip}")
        return {
            'timestamp': format_timestamp(timestamp),
            'source_ip': ip,
            'username': username,
            'event_type': 'failed_login',
            'raw_log': line
        }

    # Try successful RDP login
    match = re.match(success_rdp_pattern, line)
    if match:
        timestamp, username, ip, port = match.groups()
        logger.debug(f"Parsed Windows successful login: {username} from {ip}")
        return {
            'timestamp': format_timestamp(timestamp),
            'source_ip': ip,
            'username': username,
            'event_type': 'successful_login',
            'raw_log': line
        }

    # Try connection attempt (port scan)
    match = re.match(connection_pattern, line)
    if match:
        timestamp, ip, port = match.groups()
        logger.debug(f"Parsed connection attempt: {ip}:{port}")
        return {
            'timestamp': format_timestamp(timestamp),
            'source_ip': ip,
            'username': 'N/A',
            'event_type': f'connection_port_{port}',
            'raw_log': line
        }

    logger.debug(f"Unmatched Windows log line: {line[:80]}")
    return None
