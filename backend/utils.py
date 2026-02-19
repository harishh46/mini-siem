"""
utils.py — Utility Functions
=============================
Common helper functions used across the Mini SIEM system:
- Logging setup
- Input validation
- Log hashing for deduplication
"""

import re
import hashlib
import logging
from datetime import datetime


def setup_logging(log_file=None, level='INFO'):
    """
    Configure the Python logging module for the application.

    Args:
        log_file: Optional path to a log file. If None, logs to console only.
        level: Logging level string (DEBUG, INFO, WARNING, ERROR, CRITICAL).

    Returns:
        Configured logger instance.
    """
    log_level = getattr(logging, level.upper(), logging.INFO)

    # Create formatter
    formatter = logging.Formatter(
        '[%(asctime)s] %(levelname)-8s %(name)-20s %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

    # Root logger configuration
    logger = logging.getLogger('mini_siem')
    logger.setLevel(log_level)

    # Avoid adding duplicate handlers
    if logger.handlers:
        return logger

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(log_level)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    # File handler (if path provided)
    if log_file:
        try:
            file_handler = logging.FileHandler(log_file, encoding='utf-8')
            file_handler.setLevel(log_level)
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        except (OSError, PermissionError) as e:
            logger.warning(f"Could not create log file '{log_file}': {e}")

    return logger


def hash_log(raw_log):
    """
    Generate a SHA-256 hash of a raw log line for deduplication.

    Args:
        raw_log: The raw log string.

    Returns:
        Hexadecimal SHA-256 hash string.
    """
    return hashlib.sha256(raw_log.strip().encode('utf-8')).hexdigest()


def validate_ip(ip_address):
    """
    Validate an IPv4 address format.

    Args:
        ip_address: String to validate.

    Returns:
        True if valid IPv4 address, False otherwise.
    """
    if not ip_address or not isinstance(ip_address, str):
        return False

    pattern = r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$'
    match = re.match(pattern, ip_address)

    if not match:
        return False

    # Each octet must be 0-255
    return all(0 <= int(octet) <= 255 for octet in match.groups())


def sanitize_input(text):
    """
    Basic input sanitization to prevent injection attacks.

    Args:
        text: Input string to sanitize.

    Returns:
        Sanitized string with dangerous characters escaped.
    """
    if not isinstance(text, str):
        return str(text)

    # Remove null bytes
    text = text.replace('\x00', '')

    # Escape HTML special characters
    text = text.replace('&', '&amp;')
    text = text.replace('<', '&lt;')
    text = text.replace('>', '&gt;')
    text = text.replace('"', '&quot;')
    text = text.replace("'", '&#x27;')

    return text.strip()


def format_timestamp(timestamp_str):
    """
    Normalize various timestamp formats to a consistent ISO format.

    Args:
        timestamp_str: Timestamp string in various formats.

    Returns:
        Normalized timestamp string (YYYY-MM-DD HH:MM:SS) or original if parsing fails.
    """
    formats = [
        '%b %d %H:%M:%S',           # Linux syslog: "Feb 19 14:30:22"
        '%Y-%m-%dT%H:%M:%S',        # ISO format
        '%Y-%m-%d %H:%M:%S',        # Standard datetime
        '%m/%d/%Y %H:%M:%S',        # US format
        '%d/%m/%Y %H:%M:%S',        # EU format
    ]

    for fmt in formats:
        try:
            dt = datetime.strptime(timestamp_str.strip(), fmt)
            # For syslog format (no year), use current year
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now().year)
            return dt.strftime('%Y-%m-%d %H:%M:%S')
        except ValueError:
            continue

    # Return original if no format matches
    return timestamp_str.strip()
