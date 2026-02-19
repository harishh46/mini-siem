"""
app.py — Flask Web Application
================================
Main entry point for the Mini SIEM dashboard.

Routes:
    /         → Dashboard (metrics, charts, recent alerts)
    /logs     → Log viewer table
    /alerts   → Alert viewer table
    /report   → Generate and view incident report
    /collect  → Trigger log collection and detection (POST)
"""

import os
import sys
import logging

# Add project root to Python path so 'backend' package is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, render_template, redirect, url_for, flash, request
from backend.config import FLASK_SECRET_KEY, FLASK_DEBUG, FLASK_HOST, FLASK_PORT
from backend.database import (
    init_database, get_logs, get_alerts, get_metrics,
    get_total_logs, get_total_alerts, get_alerts_by_severity,
    get_top_attacking_ips, update_metrics
)
from backend.log_collector import collect_all_logs
from backend.detector import run_all_detections
from backend.report_generator import generate_report
from backend.utils import setup_logging

# ---------------------------------------------------------------------------
# Application Factory
# ---------------------------------------------------------------------------

app = Flask(
    __name__,
    template_folder=os.path.join(os.path.dirname(__file__), 'templates'),
    static_folder=os.path.join(os.path.dirname(__file__), 'static')
)
app.secret_key = FLASK_SECRET_KEY

# Setup logging
setup_logging(level='INFO')
logger = logging.getLogger('mini_siem.app')


# ---------------------------------------------------------------------------
# Initialize Database on Startup
# ---------------------------------------------------------------------------

with app.app_context():
    init_database()
    logger.info("Mini SIEM application initialized.")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route('/')
def dashboard():
    """
    Dashboard — main overview page.
    Displays total logs, total alerts, severity breakdown, top IPs,
    and a table of recent alerts.
    """
    total_logs = get_total_logs()
    total_alerts = get_total_alerts()
    severity = get_alerts_by_severity()
    top_ips = get_top_attacking_ips(limit=5)
    recent_alerts = get_alerts(limit=10)

    return render_template(
        'dashboard.html',
        total_logs=total_logs,
        total_alerts=total_alerts,
        high_alerts=severity.get('HIGH', 0),
        medium_alerts=severity.get('MEDIUM', 0),
        low_alerts=severity.get('LOW', 0),
        top_ips=top_ips,
        recent_alerts=recent_alerts
    )


@app.route('/logs')
def logs_view():
    """
    Logs page — displays all collected logs in a table.
    """
    all_logs = get_logs(limit=200)
    return render_template('logs.html', logs=all_logs)


@app.route('/alerts')
def alerts_view():
    """
    Alerts page — displays all security alerts with severity badges.
    """
    all_alerts = get_alerts(limit=200)
    return render_template('alerts.html', alerts=all_alerts)


@app.route('/report')
def report_view():
    """
    Report page — generates an incident report and displays it.
    """
    filepath, content = generate_report()

    if content:
        flash('Incident report generated successfully!', 'success')
    else:
        content = "Error generating report. Check logs for details."
        flash('Failed to generate report.', 'error')

    return render_template(
        'report.html',
        report_content=content,
        report_path=filepath
    )


@app.route('/collect', methods=['POST'])
def collect_logs():
    """
    Trigger log collection and detection engine.
    POST-only route to prevent accidental invocation.
    """
    logger.info("Manual log collection triggered via dashboard.")

    # Step 1: Collect and parse logs
    stats = collect_all_logs()

    # Step 2: Run detection engine
    alerts = run_all_detections()

    # Step 3: Update metrics
    update_metrics()

    flash(
        f"Collection complete! "
        f"Logs: {stats['inserted']} new / {stats['skipped']} skipped. "
        f"Alerts: {len(alerts)} new.",
        'success'
    )

    return redirect(url_for('dashboard'))


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------

@app.errorhandler(404)
def page_not_found(e):
    """Handle 404 errors."""
    return render_template('base.html', error="Page not found (404)"), 404


@app.errorhandler(500)
def internal_error(e):
    """Handle 500 errors."""
    logger.error(f"Internal server error: {e}")
    return render_template('base.html', error="Internal server error (500)"), 500


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    logger.info("=" * 60)
    logger.info("  Mini SIEM System Starting...")
    logger.info(f"  Dashboard: http://127.0.0.1:{FLASK_PORT}")
    logger.info("=" * 60)

    app.run(
        host=FLASK_HOST,
        port=FLASK_PORT,
        debug=FLASK_DEBUG
    )
