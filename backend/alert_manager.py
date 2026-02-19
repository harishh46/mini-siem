"""
alert_manager.py — Alert System Module
========================================
Handles alert creation, database insertion, and email notifications.

Responsibilities:
    - Create and store alerts in the database
    - Send email notifications via SMTP with TLS
    - Handle authentication and network errors gracefully
"""

import logging
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

from backend.config import (
    SMTP_SERVER, SMTP_PORT,
    SENDER_EMAIL, SENDER_PASSWORD, RECEIVER_EMAIL,
    EMAIL_ENABLED
)
from backend.database import insert_alert

logger = logging.getLogger('mini_siem.alert_manager')


def create_alert(alert_type, severity, source_ip, description):
    """
    Create a new alert: insert into database and optionally send email.

    Args:
        alert_type: Type of alert (e.g., 'Brute Force', 'Port Scan').
        severity: Severity level ('HIGH', 'MEDIUM', 'LOW').
        source_ip: Source IP address triggering the alert.
        description: Detailed description of the alert.

    Returns:
        Dictionary of the created alert.
    """
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    alert = {
        'alert_type': alert_type,
        'severity': severity,
        'source_ip': source_ip,
        'timestamp': timestamp,
        'description': description
    }

    # Insert into database
    if insert_alert(alert):
        logger.info(
            f"Alert created: [{severity}] {alert_type} from {source_ip}"
        )
    else:
        logger.error(f"Failed to insert alert into database: {alert}")

    # Send email notification (non-blocking — failures are logged)
    if EMAIL_ENABLED:
        send_email_notification(alert)
    else:
        logger.info("Email notifications disabled (credentials not configured).")

    return alert


def send_email_notification(alert):
    """
    Send an email notification for a security alert using SMTP with TLS.

    The email contains an HTML-formatted alert summary with:
        - Alert Type
        - Severity (color-coded)
        - Source IP
        - Timestamp
        - Description

    Args:
        alert: Dictionary with alert details.
    """
    try:
        # Build the email message
        msg = MIMEMultipart('alternative')
        msg['Subject'] = (
            f"[SIEM ALERT] [{alert['severity']}] {alert['alert_type']} "
            f"— {alert['source_ip']}"
        )
        msg['From'] = SENDER_EMAIL
        msg['To'] = RECEIVER_EMAIL

        # Severity color mapping
        severity_colors = {
            'HIGH': '#e74c3c',    # Red
            'MEDIUM': '#f39c12',  # Orange
            'LOW': '#3498db'      # Blue
        }
        color = severity_colors.get(alert['severity'], '#95a5a6')

        # HTML email template
        html_body = f"""
        <html>
        <body style="font-family: Arial, sans-serif; background-color: #1a1a2e; color: #e0e0e0; padding: 20px;">
            <div style="max-width: 600px; margin: 0 auto; background-color: #16213e; border-radius: 10px; padding: 25px; border-left: 5px solid {color};">
                <h2 style="color: {color}; margin-top: 0;">
                    🚨 Security Alert — {alert['alert_type']}
                </h2>

                <table style="width: 100%; border-collapse: collapse; margin: 15px 0;">
                    <tr>
                        <td style="padding: 10px; border-bottom: 1px solid #2a3a5c; font-weight: bold; width: 130px;">Alert Type:</td>
                        <td style="padding: 10px; border-bottom: 1px solid #2a3a5c;">{alert['alert_type']}</td>
                    </tr>
                    <tr>
                        <td style="padding: 10px; border-bottom: 1px solid #2a3a5c; font-weight: bold;">Severity:</td>
                        <td style="padding: 10px; border-bottom: 1px solid #2a3a5c;">
                            <span style="background-color: {color}; color: white; padding: 3px 10px; border-radius: 4px; font-weight: bold;">
                                {alert['severity']}
                            </span>
                        </td>
                    </tr>
                    <tr>
                        <td style="padding: 10px; border-bottom: 1px solid #2a3a5c; font-weight: bold;">Source IP:</td>
                        <td style="padding: 10px; border-bottom: 1px solid #2a3a5c; font-family: monospace;">{alert['source_ip']}</td>
                    </tr>
                    <tr>
                        <td style="padding: 10px; border-bottom: 1px solid #2a3a5c; font-weight: bold;">Timestamp:</td>
                        <td style="padding: 10px; border-bottom: 1px solid #2a3a5c;">{alert['timestamp']}</td>
                    </tr>
                    <tr>
                        <td style="padding: 10px; font-weight: bold;">Description:</td>
                        <td style="padding: 10px;">{alert['description']}</td>
                    </tr>
                </table>

                <p style="color: #7f8c8d; font-size: 12px; margin-top: 20px; border-top: 1px solid #2a3a5c; padding-top: 10px;">
                    This alert was generated by Mini SIEM System.
                    Please investigate promptly.
                </p>
            </div>
        </body>
        </html>
        """

        msg.attach(MIMEText(html_body, 'html'))

        # Connect to SMTP server and send
        logger.info(f"Sending email alert to {RECEIVER_EMAIL}...")

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=10) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.sendmail(SENDER_EMAIL, RECEIVER_EMAIL, msg.as_string())

        logger.info(f"Email alert sent successfully to {RECEIVER_EMAIL}")

    except smtplib.SMTPAuthenticationError as e:
        logger.error(
            f"SMTP authentication failed. Check email credentials. Error: {e}"
        )
    except smtplib.SMTPConnectError as e:
        logger.error(
            f"Could not connect to SMTP server {SMTP_SERVER}:{SMTP_PORT}. Error: {e}"
        )
    except smtplib.SMTPException as e:
        logger.error(f"SMTP error while sending alert email: {e}")
    except ConnectionError as e:
        logger.error(f"Network error while sending alert email: {e}")
    except Exception as e:
        logger.error(f"Unexpected error sending alert email: {e}")
