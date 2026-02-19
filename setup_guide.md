# 📋 Setup Guide — Mini SIEM System

## Prerequisites

- **Python 3.8+** installed
- **pip** package manager
- **Git** (optional, for version control)
- **Gmail account** (optional, for email alerts)

---

## Step 1: Clone / Download the Project

```bash
git clone https://github.com/yourusername/mini-siem.git
cd mini-siem
```

Or download and extract the ZIP file.

---

## Step 2: Create Virtual Environment

**Windows:**
```powershell
python -m venv venv
venv\Scripts\activate
```

**Linux/Mac:**
```bash
python3 -m venv venv
source venv/bin/activate
```

You should see `(venv)` in your terminal prompt.

---

## Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

This installs: Flask, pandas, python-dotenv, email-validator.

---

## Step 4: Configure Environment Variables

Edit the `.env` file in the project root:

```env
# Flask
FLASK_SECRET_KEY=change-this-to-a-random-string

# SMTP Email (Optional — leave empty to disable)
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SENDER_EMAIL=your-email@gmail.com
SENDER_PASSWORD=your-app-password
RECEIVER_EMAIL=receiver@gmail.com

# Database
DATABASE_PATH=mini_siem.db
```

### Gmail App Password Setup

1. Go to [Google Account Security](https://myaccount.google.com/security)
2. Enable **2-Step Verification**
3. Go to **App passwords** (search in account settings)
4. Generate a new app password for "Mail"
5. Copy the 16-character password into `SENDER_PASSWORD`

> **Note:** If you don't configure email, the system still works — alerts are stored in the database but email notifications are skipped.

---

## Step 5: Run the Application

```bash
python backend/app.py
```

You should see:

```
[INFO] Mini SIEM System Starting...
[INFO] Dashboard: http://127.0.0.1:5000
```

---

## Step 6: Use the Dashboard

1. Open **http://127.0.0.1:5000** in your browser
2. Click **"Collect & Analyze Logs"** to process sample logs
3. Navigate to **Logs** to see parsed entries
4. Navigate to **Alerts** to see detected threats
5. Navigate to **Report** to generate an incident report

---

## Troubleshooting

### "Module not found" error
```bash
# Make sure venv is activated
venv\Scripts\activate  # Windows
source venv/bin/activate  # Linux/Mac

# Reinstall dependencies
pip install -r requirements.txt
```

### "Running scripts is disabled" (Windows PowerShell)
```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### Port 5000 already in use
Edit `backend/config.py` and change `FLASK_PORT = 5000` to another port (e.g., 5001).

### Email not sending
- Verify `.env` credentials are correct
- Ensure Gmail "App passwords" are used (not regular password)
- Check firewall doesn't block port 587
- Check the terminal logs for SMTP error messages

### Database errors
Delete `mini_siem.db` and restart — it will be recreated automatically.
