"""
log_collector.py — Log Collection Module
==========================================
Reads log files from the filesystem, parses them into structured
dictionaries, and inserts them into the database.

Responsibilities:
    - Read Linux and Windows sample log files
    - Call the appropriate parser for each line
    - Insert parsed logs into the database (skipping duplicates)
    - Track collection statistics
"""

import os
import logging

from backend.config import LINUX_LOG_FILE, WINDOWS_LOG_FILE
from backend.parser import parse_linux_log, parse_windows_log
from backend.database import insert_log

logger = logging.getLogger('mini_siem.log_collector')


def collect_linux_logs(filepath=None):
    """
    Read and parse Linux auth log file line by line.

    Args:
        filepath: Path to the Linux log file. Defaults to config value.

    Returns:
        Dictionary with collection stats: {'total': N, 'inserted': M, 'skipped': S}.
    """
    filepath = filepath or LINUX_LOG_FILE
    stats = {'total': 0, 'inserted': 0, 'skipped': 0}

    if not os.path.exists(filepath):
        logger.warning(f"Linux log file not found: {filepath}")
        return stats

    logger.info(f"Collecting Linux logs from: {filepath}")

    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                stats['total'] += 1

                # Parse the log line
                parsed = parse_linux_log(line)
                if parsed is None:
                    logger.debug(f"Could not parse line: {line[:60]}")
                    stats['skipped'] += 1
                    continue

                # Insert into database (returns False if duplicate)
                if insert_log(parsed):
                    stats['inserted'] += 1
                else:
                    stats['skipped'] += 1

    except (IOError, OSError) as e:
        logger.error(f"Error reading Linux log file: {e}")
    except Exception as e:
        logger.error(f"Unexpected error collecting Linux logs: {e}")

    logger.info(
        f"Linux log collection complete — "
        f"Total: {stats['total']}, Inserted: {stats['inserted']}, "
        f"Skipped: {stats['skipped']}"
    )
    return stats


def collect_windows_logs(filepath=None):
    """
    Read and parse Windows Security Event log file line by line.

    Args:
        filepath: Path to the Windows log file. Defaults to config value.

    Returns:
        Dictionary with collection stats: {'total': N, 'inserted': M, 'skipped': S}.
    """
    filepath = filepath or WINDOWS_LOG_FILE
    stats = {'total': 0, 'inserted': 0, 'skipped': 0}

    if not os.path.exists(filepath):
        logger.warning(f"Windows log file not found: {filepath}")
        return stats

    logger.info(f"Collecting Windows logs from: {filepath}")

    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                stats['total'] += 1

                # Parse the log line
                parsed = parse_windows_log(line)
                if parsed is None:
                    logger.debug(f"Could not parse line: {line[:60]}")
                    stats['skipped'] += 1
                    continue

                # Insert into database (returns False if duplicate)
                if insert_log(parsed):
                    stats['inserted'] += 1
                else:
                    stats['skipped'] += 1

    except (IOError, OSError) as e:
        logger.error(f"Error reading Windows log file: {e}")
    except Exception as e:
        logger.error(f"Unexpected error collecting Windows logs: {e}")

    logger.info(
        f"Windows log collection complete — "
        f"Total: {stats['total']}, Inserted: {stats['inserted']}, "
        f"Skipped: {stats['skipped']}"
    )
    return stats


def collect_all_logs():
    """
    Orchestrate collection from all log sources.

    Returns:
        Combined stats dictionary.
    """
    logger.info("=" * 50)
    logger.info("Starting full log collection cycle")
    logger.info("=" * 50)

    linux_stats = collect_linux_logs()
    windows_stats = collect_windows_logs()

    combined = {
        'total': linux_stats['total'] + windows_stats['total'],
        'inserted': linux_stats['inserted'] + windows_stats['inserted'],
        'skipped': linux_stats['skipped'] + windows_stats['skipped'],
        'linux': linux_stats,
        'windows': windows_stats
    }

    logger.info(
        f"Full collection complete — "
        f"Total: {combined['total']}, Inserted: {combined['inserted']}, "
        f"Skipped: {combined['skipped']}"
    )

    return combined
