# 🛡️ CyberGuardian: Advanced Security Analysis Platform

![CyberGuardian Banner](https://img.shields.io/badge/Security-Enterprise--Grade-red?style=for-the-badge&logo=shield)
![Status](https://img.shields.io/badge/Status-Production--Ready-green?style=for-the-badge)

CyberGuardian is a comprehensive, local-first cybersecurity platform designed for deep threat intelligence and vulnerability assessment. It combines a high-performance Python backend with a modern React dashboard to provide industry-standard scanning without relying on external cloud databases.

---

## 🌟 Key Features

### 🔍 Comprehensive Security Scanning
- **WHOIS & DNS Analysis**: Deep-dive into domain registration, ownership, and full DNS record examination (SPF, DMARC, DKIM).
- **SSL Certificate Audit**: Full inspection of CA, validity, and encryption cipher suites.
- **Network Mapping**: IP Geolocation and common port scanning (21, 22, 25, 53, 80, 443).

### 🧠 Threat Intelligence (PhishTank Integrated)
- **Verified Threat Data**: Integrated with over 50,000+ verified phishing URLs for instant blacklist checking.
- **ML Phishing Detection**: Real-time analysis of suspicious URLs using specialized machine learning models.
- **Threat Scoring**: Proprietary 0-100 risk scoring algorithm based on multi-vector analysis.

### 🔐 Local-First & Private
- **Zero Cloud Dependency**: Replaced Supabase/Firebase with a local SQLite database for complete data sovereignty.
- **Secure Auth**: JWT-based authentication with bcrypt password hashing.

---

## 📸 Dashboard Preview

### Landing Page
<img src="images/landingpage.png" width="100%" alt="Landing Page">

### User Dashboard
<img src="images/dashboard-user.png" width="100%" alt="Main Dashboard">

### Guest Dashboard
<img src="images/dashboard-guest.png" width="100%" alt="Guest Dashboard">

### Authentication Pages
<div align="center">
  <img src="images/loginpage.png" width="48%" alt="Login Page">
  <img src="images/registerpage.png" width="48%" alt="Registration Page">
</div>

### Phishing Detector
<img src="images/phishing-detector-page.png" width="100%" alt="Phishing Detector">

### Threat Intelligence
<img src="images/threat-detection-page.png" width="100%" alt="Threat Intelligence">

### Vulnerability Scanner
<img src="images/vulnerability-scanner-page.png" width="100%" alt="Vulnerability Scanner">

### Full Security Scan
<img src="images/fullscan-page.png" width="100%" alt="Full Security Scan">

---

## 🚀 Tech Stack

- **Frontend**: React 18, TypeScript, Tailwind CSS, Framer Motion, Recharts.
- **Backend**: Python 3.10, Flask, JWT-Extended, SQLAlchemy.
- **Database**: SQLite (Local-first persistent storage).
- **Scanning Engine**: `python-whois`, `dnspython`, `scikit-learn`, `pandas`.

---

## 📂 Project Structure

```bash
CYBERGUARDIAN/
├── backend/                # Flask API & Security Modules
│   ├── data/               # Local SQLite storage (.db)
│   ├── phishing_detector/  # ML Models for URL analysis
│   ├── threat_detection/   # Log analysis & threat detection
│   └── vulnerability_scanner/ # XSS, SQLi, and Header scanners
├── frontend/               # React Dashboard
│   └── dashboard/          # Source code, UI components, & state
├── docker/                 # Deployment configurations
└── .env.example            # Environment setup guide
```

---

## 🛠️ Installation & Setup

### 1. Backend Setup
```bash
cd backend
python -m venv venv
source venv/bin/activate # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
python app.py
```

### 2. Frontend Setup
```bash
cd frontend/dashboard
npm install
cp .env.example .env
npm start
```

---

## 🧪 Testing the Platform
1. **Registration**: Create a local account (verified against bcrypt hashing).
2. **Comprehensive Scan**: Enter a domain (e.g., `google.com`) to see WHOIS, DNS, and SSL data.
3. **Phishing Check**: Test a URL against the integrated 50,000+ PhishTank records.
4. **Reports**: Generate detailed security audits in the "Reports" section.

---

## 🤝 Contributing
Contributions are welcome! Please feel free to submit a Pull Request.

---
*Built for security researchers and enterprise administrators.*
