"""
config.py — Central Configuration Module
=========================================
Loads settings from .env file and provides configuration constants
for all modules in the Mini SIEM system.
"""

import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv(os.path.join(os.path.dirname(os.path.dirname(__file__)), '.env'))


# ---------------------------------------------------------------------------
# Flask Configuration
# ---------------------------------------------------------------------------
FLASK_SECRET_KEY = os.getenv('FLASK_SECRET_KEY', 'default-secret-key-change-me')
FLASK_DEBUG = os.getenv('FLASK_DEBUG', 'True').lower() == 'true'
FLASK_HOST = '0.0.0.0'
FLASK_PORT = 5000

# ---------------------------------------------------------------------------
# Database Configuration
# ---------------------------------------------------------------------------
DATABASE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    os.getenv('DATABASE_PATH', 'mini_siem.db')
)

# ---------------------------------------------------------------------------
# SMTP Email Configuration
# ---------------------------------------------------------------------------
SMTP_SERVER = os.getenv('SMTP_SERVER', 'smtp.gmail.com')
SMTP_PORT = int(os.getenv('SMTP_PORT', 587))
SENDER_EMAIL = os.getenv('SENDER_EMAIL', '')
SENDER_PASSWORD = os.getenv('SENDER_PASSWORD', '')
RECEIVER_EMAIL = os.getenv('RECEIVER_EMAIL', '')
EMAIL_ENABLED = bool(SENDER_EMAIL and SENDER_PASSWORD and RECEIVER_EMAIL)

# ---------------------------------------------------------------------------
# Log File Paths
# ---------------------------------------------------------------------------
LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'logs')
LINUX_LOG_FILE = os.path.join(LOG_DIR, 'sample_linux.log')
WINDOWS_LOG_FILE = os.path.join(LOG_DIR, 'sample_windows.log')

# ---------------------------------------------------------------------------
# Report Output Directory
# ---------------------------------------------------------------------------
REPORT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'reports')

# ---------------------------------------------------------------------------
# Detection Engine Thresholds
# ---------------------------------------------------------------------------

# Brute Force: N failed logins from same IP within T seconds
BRUTE_FORCE_THRESHOLD = 5          # minimum failed attempts
BRUTE_FORCE_WINDOW_SECONDS = 120   # 2-minute window

# Port Scan: Same IP connects to N+ different ports within T seconds
PORT_SCAN_THRESHOLD = 10           # minimum distinct ports
PORT_SCAN_WINDOW_SECONDS = 60      # 1-minute window

# Suspicious Login Time: logins between START and END hour (24h format)
SUSPICIOUS_HOUR_START = 0          # midnight
SUSPICIOUS_HOUR_END = 4            # 4:00 AM

# ---------------------------------------------------------------------------
# Application Logging
# ---------------------------------------------------------------------------
APP_LOG_LEVEL = 'INFO'
APP_LOG_FILE = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), 'logs', 'siem_app.log'
)
