# 📘 Documentation — Mini SIEM System

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Database Schema](#2-database-schema)
3. [Detection Logic](#3-detection-logic)
4. [Data Flow](#4-data-flow)
5. [Security Practices](#5-security-practices)
6. [Testing Scenarios](#6-testing-scenarios)
7. [Limitations](#7-limitations)
8. [Future Improvements](#8-future-improvements)
9. [SIEM Comparison](#9-siem-comparison-splunk--qradar-vs-mini-siem)
10. [Career Section](#10-career-section)

---

## 1. Architecture Overview

The Mini SIEM follows a **layered modular architecture** where each module has a single responsibility:

```
┌───────────────────────────────────────────────────────────┐
│                   PRESENTATION LAYER                      │
│               Flask Dashboard (app.py)                    │
│         Routes: / | /logs | /alerts | /report             │
├───────────────────────────────────────────────────────────┤
│                   BUSINESS LOGIC LAYER                    │
│  ┌──────────────┐ ┌──────────────┐ ┌───────────────────┐ │
│  │  Detection    │ │    Alert     │ │     Report        │ │
│  │  Engine       │ │   Manager    │ │    Generator      │ │
│  │ (detector.py) │ │(alert_mgr.py)│ │(report_gen.py)    │ │
│  └──────────────┘ └──────────────┘ └───────────────────┘ │
├───────────────────────────────────────────────────────────┤
│                   DATA INGESTION LAYER                    │
│  ┌──────────────┐ ┌──────────────┐                       │
│  │     Log      │ │    Parser    │                       │
│  │  Collector   │ │   Module     │                       │
│  │(collector.py)│ │ (parser.py)  │                       │
│  └──────────────┘ └──────────────┘                       │
├───────────────────────────────────────────────────────────┤
│                    DATA LAYER                             │
│              SQLite Database (database.py)                │
│           Tables: logs | alerts | metrics                 │
└───────────────────────────────────────────────────────────┘
```

**Module Responsibilities:**
- **config.py** — Loads `.env` and provides constants
- **utils.py** — Logging, hashing, validation helpers
- **database.py** — All SQLite CRUD operations
- **parser.py** — Regex-based log line parsing
- **log_collector.py** — File reading and ingestion orchestration
- **detector.py** — Rule-based threat detection
- **alert_manager.py** — Alert creation and email dispatch
- **report_generator.py** — Incident report generation
- **app.py** — Flask web interface

---

## 2. Database Schema

### `logs` table
| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PK | Auto-increment ID |
| timestamp | TEXT | Normalized event timestamp |
| source_ip | TEXT | Source IP address |
| username | TEXT | Username involved |
| event_type | TEXT | Event category (failed_login, successful_login, etc.) |
| raw_log | TEXT | Original log line |
| log_hash | TEXT UNIQUE | SHA-256 hash for deduplication |
| created_at | TEXT | Record insertion timestamp |

### `alerts` table
| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PK | Auto-increment ID |
| alert_type | TEXT | Detection rule name |
| severity | TEXT | HIGH, MEDIUM, or LOW |
| source_ip | TEXT | Offending IP address |
| timestamp | TEXT | Alert generation timestamp |
| description | TEXT | Detailed alert description |
| created_at | TEXT | Record insertion timestamp |

### `metrics` table
| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PK | Always 1 (singleton row) |
| total_logs | INTEGER | Count of all logs |
| total_alerts | INTEGER | Count of all alerts |
| last_updated | TEXT | Last metrics refresh timestamp |

---

## 3. Detection Logic

### Rule 1: Brute Force Detection (HIGH)

**Condition:** ≥5 failed login attempts from the same IP within a 2-minute window.

**Algorithm:**
1. Query all `failed_login` events from the database
2. Group by `source_ip`
3. Sort each group's timestamps chronologically
4. Use a **sliding window** — for each position `i`, check if `timestamp[i+4] - timestamp[i] ≤ 120 seconds`
5. If match found and no duplicate alert exists → create HIGH alert

### Rule 2: Port Scan Detection (MEDIUM)

**Condition:** Same IP connects to ≥10 distinct ports within 60 seconds.

**Algorithm:**
1. Query all `connection_port_*` events
2. Group by `source_ip`
3. For each IP, use a sliding window to find any 60-second span containing ≥10 unique ports
4. If match found → create MEDIUM alert

### Rule 3: Suspicious Login Time (LOW)

**Condition:** Successful login between 00:00 and 04:00.

**Algorithm:**
1. Query all `successful_login` events
2. Extract the hour from each timestamp
3. If `0 ≤ hour < 4` → create LOW alert

---

## 4. Data Flow

```
Sample Log Files                      Database
  (Linux/Win)                        (SQLite)
       │                                 │
       ▼                                 │
  log_collector.py  ──────────────►  INSERT logs
       │                                 │
       ▼                                 │
    parser.py                            │
  (regex extract)                        │
                                         ▼
                                    detector.py
                                  (query + analyze)
                                         │
                                         ▼
                                  alert_manager.py
                                    ┌────┴────┐
                                    ▼         ▼
                              INSERT alert  Send Email
                                    │
                                    ▼
                               Flask Dashboard
                              (display results)
```

---

## 5. Security Practices

| Practice | Implementation |
|----------|---------------|
| No hardcoded secrets | `.env` file with `python-dotenv` |
| Parameterized queries | All SQL uses `?` placeholders |
| Input sanitization | `utils.sanitize_input()` escapes HTML |
| Structured logging | Python `logging` module (no `print()`) |
| Exception handling | Try/except blocks in all modules |
| Deduplication | SHA-256 hash prevents duplicate log insertion |
| SMTP security | TLS encryption for email transport |

---

## 6. Testing Scenarios

### Scenario 1: Brute Force Attack
The sample Linux log contains **6 consecutive failed logins** from `192.168.1.100` within seconds:
```
Feb 19 02:15:01 ... Failed password for admin from 192.168.1.100
Feb 19 02:15:05 ... Failed password for admin from 192.168.1.100
(... 4 more within 2 minutes)
```
**Expected:** HIGH severity "Brute Force" alert for IP `192.168.1.100`.

### Scenario 2: Port Scan
The sample Windows log contains **12 connection attempts** from `10.0.0.200` to ports 80, 443, 8080, 22, 23, 25, 53, 110, 143, 993, 3306, 5432 — all within 11 seconds:
```
2026-02-19 10:00:00 Connection SourceIP=10.0.0.200 Port=80
2026-02-19 10:00:01 Connection SourceIP=10.0.0.200 Port=443
(... 10 more)
```
**Expected:** MEDIUM severity "Port Scan" alert for IP `10.0.0.200`.

### Scenario 3: Suspicious Login Time
The sample logs contain logins at 01:30 and 03:15:
```
Feb 19 01:30:00 ... Accepted password for admin from 192.168.1.200
Feb 19 03:15:45 ... Accepted password for backup from 10.0.0.99
```
**Expected:** LOW severity "Suspicious Login Time" alerts for these IPs.

### How to Simulate Attack Logs Manually
Add lines to `logs/sample_linux.log`:
```
Feb 20 03:00:01 server sshd[99901]: Failed password for root from 10.10.10.10 port 22 ssh2
Feb 20 03:00:02 server sshd[99902]: Failed password for root from 10.10.10.10 port 22 ssh2
Feb 20 03:00:03 server sshd[99903]: Failed password for root from 10.10.10.10 port 22 ssh2
Feb 20 03:00:04 server sshd[99904]: Failed password for root from 10.10.10.10 port 22 ssh2
Feb 20 03:00:05 server sshd[99905]: Failed password for root from 10.10.10.10 port 22 ssh2
```
Then click "Collect & Analyze Logs" on the dashboard.

---

## 7. Limitations

- **Sample logs only** — does not read live system logs (`/var/log/auth.log`)
- **SQLite** — not designed for high-volume production use
- **No authentication** — dashboard is open to anyone who can access the port
- **Rule-based only** — no machine learning or behavioral analysis
- **Single-threaded** — Flask dev server, not production WSGI
- **No real-time streaming** — logs are processed in batch on button click

---

## 8. Future Improvements

- [ ] **Live log tailing** — real-time `tail -f` integration
- [ ] **PostgreSQL** — upgrade from SQLite for production scale
- [ ] **User authentication** — login system for the dashboard
- [ ] **ML-based detection** — anomaly detection using scikit-learn
- [ ] **REST API** — JSON endpoints for external integrations
- [ ] **Docker deployment** — containerized setup
- [ ] **Syslog receiver** — receive logs over UDP/TCP port 514
- [ ] **Correlation engine** — cross-reference multiple event types
- [ ] **Threat intelligence feed** — IP reputation lookups
- [ ] **MITRE ATT&CK mapping** — tag alerts with technique IDs

---

## 9. SIEM Comparison: Splunk & QRadar vs Mini SIEM

| Feature | Splunk | IBM QRadar | Mini SIEM |
|---------|--------|-----------|-----------|
| Log sources | 1000+ integrations | 400+ DSMs | 2 sample files |
| Storage | Distributed indexes | Ariel DB | SQLite |
| Detection | SPL + ML | Rules + AI | 3 rules |
| Scale | Petabytes/day | TB/day | MB |
| Correlation | Advanced | Advanced | Basic |
| Dashboards | Custom + Prebuilt | Custom + Prebuilt | 4 HTML pages |
| Cost | $$$$$ | $$$$ | Free |
| Best for | Enterprise SOC | Enterprise SOC | Learning |

**How real SIEMs work differently:**
- **Log Normalization:** Splunk/QRadar use pre-built parsers (Technology Add-ons / DSMs) for thousands of log formats
- **Correlation:** They cross-reference events across multiple sources to identify attack chains
- **Threat Intelligence:** Real-time IP/domain reputation checks against global threat feeds
- **SOAR Integration:** Automated response playbooks (block IP, disable account, create ticket)
- **Compliance:** Built-in reports for PCI-DSS, HIPAA, GDPR, SOX

---

## 10. Career Section

### 📝 Resume Bullet Points

1. **Developed a Mini SIEM system** using Python and Flask with modular architecture, implementing log collection from Linux/Windows sources, regex-based parsing, and SQLite storage with SHA-256 deduplication.

2. **Engineered a rule-based detection engine** with sliding-window algorithms to identify brute force attacks (5+ failed logins/2min), port scans (10+ ports/60s), and suspicious off-hours logins, generating severity-classified alerts.

3. **Built a real-time SOC-style dashboard** using Flask with dark-themed UI, displaying security metrics, threat distribution charts, top attacker analysis, and automated incident report generation with actionable recommendations.

### 💼 LinkedIn Description

> Built a Mini SIEM (Security Information & Event Management) system from scratch using Python, Flask, and SQLite. The system collects and parses logs from Linux and Windows sources, detects threats using rule-based analysis (brute force, port scans, suspicious logins), generates classified alerts with email notifications, and provides a professional dark-themed SOC dashboard with incident reporting. Demonstrates understanding of security operations, log analysis, threat detection, and clean modular architecture.

### 🐙 GitHub Project Description

> 🛡️ Mini SIEM System — A Python/Flask-based Security Information & Event Management system with log collection, regex parsing, rule-based threat detection (brute force/port scan/suspicious login), email alerts, SQLite storage, dark SOC dashboard, and incident reporting.

### 🎤 Interview Questions & Answers

**Q1: What is SIEM and why is it important?**
> SIEM (Security Information and Event Management) is a security solution that collects, normalizes, and analyzes log data from across an organization's IT infrastructure to detect threats, generate alerts, and support incident response. It's critical because it provides a centralized view of security events, enabling SOC teams to identify attacks that span multiple systems.

**Q2: How does your brute force detection work?**
> I use a sliding window algorithm. First, I group all failed login events by source IP. Then for each IP, I sort the timestamps and check if any consecutive window of 5 timestamps spans ≤ 2 minutes. If so, it indicates a brute force attack and triggers a HIGH severity alert. I also check for duplicate alerts to avoid flooding.

**Q3: Why did you use SQLite instead of a production database?**
> SQLite was chosen for portability and zero-configuration setup — it's ideal for a learning project that needs to run anywhere without database server installation. In production, I'd upgrade to PostgreSQL or use Elasticsearch for better full-text search and horizontal scaling.

**Q4: How do you prevent duplicate logs?**
> I generate a SHA-256 hash of each raw log line and store it in a `log_hash` column with a UNIQUE constraint. When inserting, if the hash already exists, SQLite raises an IntegrityError which I catch and skip. This ensures no log is processed twice regardless of how many times collection runs.

**Q5: What's the difference between your detection and real ML-based detection?**
> My system uses deterministic rules with fixed thresholds (e.g., 5 failures = brute force). Real ML-based detection learns baseline behavior and flags statistical anomalies — for example, a user who normally logs in from New York suddenly connecting from Russia would be flagged even with valid credentials. ML adapts to evolving threats; rules need manual updates.

**Q6: How does the email notification system work?**
> I use Python's `smtplib` with TLS encryption. When an alert is created, the alert_manager builds an HTML email with severity color-coding and sends it via SMTP (configured for Gmail). Credentials are loaded from `.env` to avoid hardcoding. All SMTP errors (auth, network, timeout) are caught and logged without crashing the application.

**Q7: Explain your project architecture.**
> I followed a layered architecture with single responsibility: Data Layer (database.py handles SQLite), Ingestion Layer (log_collector + parser read and parse files), Logic Layer (detector runs rules, alert_manager handles notifications), and Presentation Layer (Flask app with HTML/CSS). Each module is independently testable and modifiable.

**Q8: What security practices did you implement?**
> Parameterized SQL queries to prevent injection, `.env` for secret management, input sanitization for HTML escaping, structured logging instead of print(), comprehensive exception handling, SHA-256 deduplication, and SMTP TLS for email encryption.

**Q9: How would you scale this to handle 10,000 logs/second?**
> I'd replace SQLite with Elasticsearch for fast indexed searches, use Apache Kafka as a message queue for log ingestion, deploy multiple parser workers, implement the detection engine as streaming analytics (Apache Flink or Spark Streaming), and use Redis for caching dashboard metrics. The Flask frontend would move behind Nginx with Gunicorn workers.

**Q10: How is this different from Splunk or QRadar?**
> Splunk supports 1000+ data source integrations, petabyte-scale distributed storage, SPL query language, machine learning, and SOAR automation. QRadar adds behavioral analytics and offense management. Mine handles 2 log types with 3 detection rules and SQLite — it demonstrates the foundational concepts (collect → parse → detect → alert → visualize) that these enterprise tools implement at massive scale with much greater sophistication.

### 🎤 How to Explain This Project in an Interview

> "I built a Mini SIEM system to demonstrate my understanding of security operations. The system follows a clean modular architecture — I have a log collector that reads Linux and Windows log files, a parser that uses regex to extract structured data like IPs, usernames, and timestamps, and a SQLite database for storage with SHA-256 deduplication.
>
> The core of the system is the detection engine, which implements three rules: brute force detection using a sliding window algorithm, port scan detection by counting distinct ports per IP within a time window, and suspicious login time detection for off-hours access.
>
> When threats are detected, the alert manager stores alerts in the database and sends HTML-formatted email notifications via SMTP. Everything is visualized through a Flask dashboard with a dark SOC-style theme showing metrics cards, severity charts, and alert tables.
>
> I also built an incident report generator that creates professional text reports with executive summaries and security recommendations. The entire project follows security best practices — parameterized queries, environment variable secrets, input sanitization, and structured logging."
