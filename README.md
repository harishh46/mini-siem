# 🛡️ Mini SIEM System

**Security Information and Event Management — Python & Flask**

A production-style Mini SIEM system that simulates real Security Operations Center (SOC) monitoring behavior. Collects system logs, parses them into structured data, detects suspicious activities using rule-based detection, generates alerts with email notifications, and provides a professional dark-themed Flask dashboard.

---

## 🌟 Features

| Feature | Description |
|---------|-------------|
| **Log Collection** | Reads Linux auth logs & Windows Security EventLog |
| **Log Parsing** | Regex-based extraction of IPs, usernames, timestamps, events |
| **SQLite Storage** | Structured storage with deduplication via SHA-256 hashing |
| **Brute Force Detection** | 5+ failed logins from same IP within 2 minutes → HIGH alert |
| **Port Scan Detection** | 10+ ports from same IP within 60 seconds → MEDIUM alert |
| **Suspicious Login Time** | Logins between 00:00–04:00 → LOW alert |
| **Email Alerts** | HTML-formatted SMTP notifications with severity color-coding |
| **Flask Dashboard** | Dark SOC-style dashboard with metrics, charts, and tables |
| **Incident Reports** | Auto-generated `.txt` reports with recommendations |

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────┐
│                    Flask Dashboard                   │
│           (/, /logs, /alerts, /report)               │
├──────────┬───────────┬────────────┬─────────────────┤
│   Log    │  Parser   │ Detection  │     Alert       │
│Collector │  Module   │  Engine    │    Manager      │
├──────────┴───────────┴────────────┴─────────────────┤
│                  SQLite Database                     │
│           (logs, alerts, metrics tables)             │
└─────────────────────────────────────────────────────┘
```

Each module has a single responsibility — no spaghetti code.

---

## 📁 Project Structure

```
mini-siem/
├── backend/
│   ├── app.py              # Flask application & routes
│   ├── config.py           # Central configuration
│   ├── database.py         # SQLite data layer
│   ├── log_collector.py    # Log file reader
│   ├── parser.py           # Regex log parser
│   ├── detector.py         # Rule-based detection engine
│   ├── alert_manager.py    # Alert creation & email
│   ├── report_generator.py # Incident report writer
│   ├── utils.py            # Utilities & helpers
│   ├── templates/          # HTML templates
│   │   ├── base.html
│   │   ├── dashboard.html
│   │   ├── logs.html
│   │   ├── alerts.html
│   │   └── report.html
│   └── static/
│       └── style.css       # Dark theme CSS
├── logs/
│   ├── sample_linux.log    # Sample Linux auth logs
│   └── sample_windows.log  # Sample Windows event logs
├── reports/                # Generated reports
├── .env                    # Environment variables
├── .gitignore
├── requirements.txt
├── README.md
├── setup_guide.md
└── documentation.md
```

---

## 🚀 Quick Start

### 1. Clone & Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/mini-siem.git
cd mini-siem

# Create virtual environment
python -m venv venv

# Activate (Windows)
venv\Scripts\activate

# Activate (Linux/Mac)
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure Email (Optional)

Edit `.env` with your SMTP credentials:

```env
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SENDER_EMAIL=your-email@gmail.com
SENDER_PASSWORD=your-app-password
RECEIVER_EMAIL=receiver@gmail.com
```

### 3. Run the Application

```bash
python backend/app.py
```

### 4. Open Dashboard

Navigate to: **http://127.0.0.1:5000**

Click **"Collect & Analyze Logs"** to start processing.

---

## 📊 Dashboard Pages

| Route | Description |
|-------|-------------|
| `/` | Dashboard — metrics cards, severity chart, top IPs, recent alerts |
| `/logs` | All collected logs with event-type badges |
| `/alerts` | Security alerts with color-coded severity badges |
| `/report` | Generate and view incident reports |

---

## 🔍 Detection Rules

| Rule | Condition | Severity |
|------|-----------|----------|
| Brute Force | 5+ failed logins from same IP in 2 min | 🔴 HIGH |
| Port Scan | 10+ ports from same IP in 60 sec | 🟡 MEDIUM |
| Suspicious Login | Login between 00:00–04:00 | 🔵 LOW |

---

## 🛠️ Tech Stack

- **Backend**: Python 3, Flask
- **Database**: SQLite3
- **Parsing**: Regex (re module)
- **Email**: smtplib (SMTP/TLS)
- **Config**: python-dotenv
- **Data**: pandas
- **Frontend**: HTML5, CSS3 (dark theme)

---

## 📝 Resume Description

> Developed a Mini SIEM (Security Information and Event Management) system using Python and Flask that collects and parses system logs from Linux and Windows sources, performs rule-based threat detection (brute force, port scan, suspicious login timing), generates real-time security alerts with email notifications, and provides a professional SOC-style dashboard with incident reporting capabilities.

---

## 📄 License

This project is open source and available under the [MIT License](LICENSE).

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the project
2. Create your feature branch (`git checkout -b feature/new-feature`)
3. Commit your changes (`git commit -m 'Add new feature'`)
4. Push to the branch (`git push origin feature/new-feature`)
5. Open a Pull Request
