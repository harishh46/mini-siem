"""
report_generator.py — Incident Report Module
==============================================
Generates professional text-based incident reports summarizing
SIEM activity, alert breakdowns, and security recommendations.
"""

import os
import logging
from datetime import datetime

from backend.config import REPORT_DIR
from backend.database import (
    get_total_logs, get_total_alerts,
    get_alerts_by_severity, get_top_attacking_ips,
    get_logs, get_alerts
)

logger = logging.getLogger('mini_siem.report_generator')


def generate_report():
    """
    Generate a comprehensive incident report as a .txt file.

    The report includes:
        - Executive Summary
        - Total logs and alerts
        - Alert severity breakdown
        - Top attacking IPs
        - Time range of logs
        - Security recommendations

    Returns:
        Tuple (filepath, report_content) of the generated report,
        or (None, None) on error.
    """
    try:
        # Ensure reports directory exists
        os.makedirs(REPORT_DIR, exist_ok=True)

        # Gather data
        total_logs = get_total_logs()
        total_alerts = get_total_alerts()
        severity_breakdown = get_alerts_by_severity()
        top_ips = get_top_attacking_ips(limit=5)
        recent_logs = get_logs(limit=10)
        recent_alerts = get_alerts(limit=10)

        # Determine time range from logs
        all_logs = get_logs(limit=99999)
        if all_logs:
            timestamps = [log.get('timestamp', '') for log in all_logs if log.get('timestamp')]
            if timestamps:
                earliest = min(timestamps)
                latest = max(timestamps)
            else:
                earliest = 'N/A'
                latest = 'N/A'
        else:
            earliest = 'N/A'
            latest = 'N/A'

        # Generate report timestamp
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        filename = f"incident_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        filepath = os.path.join(REPORT_DIR, filename)

        # Build report content
        report = []
        report.append("=" * 70)
        report.append("              MINI SIEM — INCIDENT REPORT")
        report.append("=" * 70)
        report.append(f"  Report Generated: {now}")
        report.append(f"  Report File:      {filename}")
        report.append("=" * 70)
        report.append("")

        # --- Executive Summary ---
        report.append("-" * 70)
        report.append("  1. EXECUTIVE SUMMARY")
        report.append("-" * 70)
        report.append("")
        report.append(f"  This report summarizes the security events detected by the")
        report.append(f"  Mini SIEM system during the monitoring period.")
        report.append("")
        report.append(f"  Monitoring Period: {earliest} to {latest}")
        report.append(f"  Total Log Entries: {total_logs}")
        report.append(f"  Total Alerts:      {total_alerts}")
        report.append("")

        if total_alerts > 0:
            report.append(f"  ⚠  {total_alerts} security alert(s) require attention.")
        else:
            report.append(f"  ✓  No security alerts detected during this period.")
        report.append("")

        # --- Alert Severity Breakdown ---
        report.append("-" * 70)
        report.append("  2. ALERT SEVERITY BREAKDOWN")
        report.append("-" * 70)
        report.append("")
        report.append(f"  {'Severity':<15} {'Count':<10} {'Percentage':<15}")
        report.append(f"  {'-'*15} {'-'*10} {'-'*15}")

        for severity in ['HIGH', 'MEDIUM', 'LOW']:
            count = severity_breakdown.get(severity, 0)
            pct = (count / total_alerts * 100) if total_alerts > 0 else 0
            indicator = '🔴' if severity == 'HIGH' else ('🟡' if severity == 'MEDIUM' else '🔵')
            report.append(f"  {indicator} {severity:<12} {count:<10} {pct:.1f}%")

        report.append("")

        # --- Top Attacking IPs ---
        report.append("-" * 70)
        report.append("  3. TOP ATTACKING IP ADDRESSES")
        report.append("-" * 70)
        report.append("")

        if top_ips:
            report.append(f"  {'Rank':<8} {'IP Address':<20} {'Alert Count':<15}")
            report.append(f"  {'-'*8} {'-'*20} {'-'*15}")
            for rank, (ip, count) in enumerate(top_ips, 1):
                report.append(f"  {rank:<8} {ip:<20} {count:<15}")
        else:
            report.append("  No attacking IPs identified.")
        report.append("")

        # --- Recent Alerts ---
        report.append("-" * 70)
        report.append("  4. RECENT ALERTS (Last 10)")
        report.append("-" * 70)
        report.append("")

        if recent_alerts:
            for alert in recent_alerts:
                report.append(f"  [{alert.get('severity', 'N/A')}] {alert.get('alert_type', 'N/A')}")
                report.append(f"    IP: {alert.get('source_ip', 'N/A')}")
                report.append(f"    Time: {alert.get('timestamp', 'N/A')}")
                report.append(f"    Details: {alert.get('description', 'N/A')}")
                report.append("")
        else:
            report.append("  No recent alerts.")
        report.append("")

        # --- Recommendations ---
        report.append("-" * 70)
        report.append("  5. SECURITY RECOMMENDATIONS")
        report.append("-" * 70)
        report.append("")

        recommendations = []

        if severity_breakdown.get('HIGH', 0) > 0:
            recommendations.append(
                "CRITICAL: Block IPs involved in brute force attacks immediately. "
                "Implement account lockout policies and consider deploying fail2ban "
                "or equivalent intrusion prevention systems."
            )

        if severity_breakdown.get('MEDIUM', 0) > 0:
            recommendations.append(
                "IMPORTANT: Investigate port scan activity. Review firewall rules "
                "and close unnecessary ports. Consider implementing network "
                "segmentation."
            )

        if severity_breakdown.get('LOW', 0) > 0:
            recommendations.append(
                "ADVISORY: Review off-hours login activity. Verify that late-night "
                "logins are authorized. Implement multi-factor authentication for "
                "sensitive accounts."
            )

        # General recommendations
        recommendations.extend([
            "Ensure all systems have up-to-date patches and security updates.",
            "Review and rotate credentials for any compromised accounts.",
            "Enable multi-factor authentication (MFA) on all critical systems.",
            "Conduct regular security awareness training for all users.",
            "Set up automated log forwarding to centralize monitoring."
        ])

        for i, rec in enumerate(recommendations, 1):
            report.append(f"  {i}. {rec}")
            report.append("")

        # --- Footer ---
        report.append("=" * 70)
        report.append("  END OF REPORT")
        report.append(f"  Generated by Mini SIEM System — {now}")
        report.append("=" * 70)

        # Write to file
        report_content = '\n'.join(report)

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(report_content)

        logger.info(f"Incident report generated: {filepath}")
        return filepath, report_content

    except Exception as e:
        logger.error(f"Error generating report: {e}")
        return None, None
