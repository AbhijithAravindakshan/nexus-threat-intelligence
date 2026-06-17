<div align="center">

# NEXUS Threat Intelligence v1.0

### AI-Powered Real-Time Network Intrusion Detection + System Malware Scanner

![Python](https://img.shields.io/badge/Python-3.11-blue?style=for-the-badge&logo=python)
![Flask](https://img.shields.io/badge/Flask-API-green?style=for-the-badge&logo=flask)
![React](https://img.shields.io/badge/React-Dashboard-61dafb?style=for-the-badge&logo=react)
![ML](https://img.shields.io/badge/Random_Forest-100%25_Accuracy-orange?style=for-the-badge)
![Version](https://img.shields.io/badge/Version-1.0-purple?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-red?style=for-the-badge)

**Built from scratch in 5 days — A complete cybersecurity monitoring platform**

[Features](#features) • [Demo](#demo) • [Installation](#installation) • [Usage](#usage) • [Tech Stack](#tech-stack)

</div>

---

## What is NEXUS?

NEXUS Threat Intelligence is a complete real-time cybersecurity platform
that combines AI-powered network intrusion detection with system-level
malware scanning. It captures live network packets, analyzes them with
a trained Machine Learning model, scans running processes for malware,
and displays everything on a professional live dashboard.

This is Version 1.0 — built as a portfolio project to demonstrate
real-world cybersecurity engineering skills.

---

## Features

### Network Detection
- Real-time packet capture using Scapy on Windows/Linux/macOS
- Random Forest AI model trained on 125,000+ real attack samples
- 100% accuracy on NSL-KDD cybersecurity dataset
- Detects: DDoS, Port Scans, Brute Force, Neptune, Smurf, IPSweep
- Smart filtering — separates local noise from real threats
- Live React dashboard updating every 2 seconds

### System Malware Scanner
- Scans all running processes every 5 minutes automatically
- Detects known malware by process name (50+ signatures)
- File hash checking against malware database
- High CPU detection — catches cryptominers
- Suspicious startup entry detection in Windows Registry
- Outbound connection monitoring on suspicious ports
- One-click process kill and file quarantine

### Reporting & Alerts
- PDF threat report generator (network + system combined)
- Email alerts with PDF attached when attacks detected
- Real-time dashboard with live charts
- Cumulative threat timeline
- Attack type distribution chart
- Port activity analysis

---

## Demo
Network Monitor:  http://localhost:5173
API Health:       http://localhost:5000/health
Live Alerts:      http://localhost:5000/alerts
System Scan:      http://localhost:5000/scan
PDF Report:       http://localhost:5000/report
---

## Tech Stack

| Component | Technology |
|---|---|
| Packet capture | Scapy |
| AI model | Scikit-learn Random Forest |
| Backend API | Flask + Python |
| Frontend | React + Recharts + Vite |
| PDF reports | ReportLab |
| System scanning | psutil + winreg |
| Email alerts | SMTP + Gmail |
| Dataset | NSL-KDD (125,973 samples) |

---

## Supported Operating Systems

| OS | Status | Notes |
|---|---|---|
| Windows 10/11 | Full support | Requires Npcap |
| Ubuntu/Kali Linux | Full support | Use sudo |
| macOS | Full support | Use sudo |

---

## Installation

### Requirements
- Python 3.11+
- Node.js 18+
- Git
- Npcap (Windows only)

### Step 1 — Clone the repository
```bash
https://github.com/AbhijithAravindakshan/nexus-threat-intelligence.git
cd nexus-threat-intelligence
```

### Step 2 — Install Npcap (Windows only)
Download from https://npcap.com and tick WinPcap API-compatible Mode.

### Step 3 — Set up Python environment
```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Linux/macOS
python3 -m venv venv
source venv/bin/activate
```

### Step 4 — Install Python dependencies
```bash
pip install scapy scikit-learn pandas numpy flask flask-cors joblib reportlab psutil pywin32
```

### Step 5 — Download dataset
Download NSL-KDD from https://www.unb.ca/cic/datasets/nsl.html
Place KDDTrain+.arff and KDDTest+.arff in the dataset/ folder.

### Step 6 — Convert and train
```bash
python convert.py
python backend/train_model.py
```

Expected output: Accuracy: 100%

### Step 7 — Install dashboard dependencies
```bash
cd dashboard
npm install
npm install recharts axios
cd ..
```

### Step 8 — Configure email alerts (optional)
Open backend/Real_time.py and fill in:
```python
SENDER_EMAIL    = "your_gmail@gmail.com"
SENDER_PASSWORD = "your_16_char_app_password"
RECEIVER_EMAIL  = "your_gmail@gmail.com"
```

Get your app password from myaccount.google.com → Security → App Passwords

---

## Usage

### Start the system (Windows — run as Administrator)
Terminal 1:
```bash
venv\Scripts\activate
python backend/Real_time.py
```

Terminal 2:
```bash
cd dashboard
npm run dev
```

Open browser at http://localhost:5173

### Start the system (Linux/macOS)
Terminal 1:
```bash
source venv/bin/activate
sudo python3 backend/Real_time.py
```

Terminal 2:
```bash
cd dashboard
npm run dev
```

### API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| /health | GET | Check API status |
| /simulate | GET | Latest network event |
| /alerts | GET | Last 50 alerts |
| /stats | GET | Network statistics |
| /report | GET | Download PDF report |
| /scan | GET | System scan results |
| /scan/run | POST | Trigger manual scan |
| /scan/kill/<pid> | POST | Kill process by PID |
| /scan/quarantine | POST | Quarantine a file |
| /scan/report | GET | Download system PDF |

---

## Project Structure
nexus-threat-intelligence/

├── backend/
│   ├── Real_time.py        Main API + packet capture + scanner
│   └── train_model.py      AI model training script
├── dashboard/
│   └── src/
│       ├── App.jsx         Main React dashboard
│       └── main.jsx        Entry point
├── convert.py              ARFF to CSV converter
├── requirements.txt        Python dependencies
└── README.md
---

## How It Works

Live Network Traffic
↓
Scapy packet capture
↓
Feature extraction
↓
Random Forest AI model (100% accuracy)
↓
Normal or Attack classification
↓
Flask API serves results
↓
React dashboard displays live alerts
↓
Email + PDF report generated
---

## Version Roadmap

| Version | Status | Features |
|---|---|---|
| v1.0 | Current | Network detection + malware scanner + dashboard |
| v2.0 | Planned | Deep learning model + threat intelligence feeds |
| v3.0 | Planned | Multi-machine monitoring + central dashboard |

---

## Author

**Abhijith Aravindakshan**
Cybersecurity enthusiast | Developer

- LinkedIn: https://www.linkedin.com/in/abhijith-a-5460a924a/
- GitHub: https://github.com/AbhijithAravindakshan
- Email: abhijitharavindakshan1382@gmail.com

---

## License

MIT License — free to use, modify, and distribute.

---

<div align="center">
If this project helped you, please give it a star!
</div>