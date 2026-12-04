# CyberGuardian

**Status: Active development**

CyberGuardian is a local cybersecurity project with a Flask API and a React dashboard. Its current code includes account registration and login, phishing detection, vulnerability scanning, and local scan-history storage.

## Current capabilities

- **Phishing detection:** The backend loads the bundled machine-learning model and exposes `POST /api/phishing/scan`.
- **PhishTank blacklist lookup:** The analyzer reads the `urls` array in `backend/database/threat_intelligence/phishtank_verified_urls_blacklist.json`. That array contains **50,864 URL entries**, counted from the bundled file. The later metadata in that JSON file is incomplete and is not used by the analyzer.
- **Scanning:** The API exposes comprehensive and vulnerability scan endpoints. Individual scanner tools depend on the installed Python packages and any external scanner services they use.
- **Accounts and history:** Registration and login use JWT access tokens and Werkzeug password hashing. App records are stored in SQLite.
- **Dashboard:** A React interface is included in `frontend/dashboard`.

The backend health endpoint is `GET /api/health`. Other API routes are defined in `backend/app.py`.

## Dashboard screenshots

### Landing page
<img src="images/landingpage.png" width="100%" alt="Landing page">

### User dashboard
<img src="images/dashboard-user.png" width="100%" alt="User dashboard">

### Guest dashboard
<img src="images/dashboard-guest.png" width="100%" alt="Guest dashboard">

### Authentication pages
<div align="center">
  <img src="images/loginpage.png" width="48%" alt="Login page">
  <img src="images/registerpage.png" width="48%" alt="Registration page">
</div>

### Phishing detector
<img src="images/phishing-detector-page.png" width="100%" alt="Phishing detector">

### Threat detection
<img src="images/threat-detection-page.png" width="100%" alt="Threat detection">

### Vulnerability scanner
<img src="images/vulnerability-scanner-page.png" width="100%" alt="Vulnerability scanner">

### Full scan
<img src="images/fullscan-page.png" width="100%" alt="Full scan">

## Project layout

```text
backend/                 Flask API, local SQLite access, and security modules
  database/threat_intelligence/  PhishTank analyzer and bundled blacklist
  phishing_detector/    Model, feature extraction, and sample URLs
  vulnerability_scanner/ Scanner modules and orchestration
frontend/dashboard/     React dashboard
docker/                 Docker configuration
images/                 Dashboard screenshots
```

## Run locally

### Backend

From the repository root:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python app.py
```

The API listens on `http://localhost:5000` by default. Configure local values through environment variables or `backend/.env`; do not commit `.env` files.

### Dashboard

In another terminal:

```powershell
cd frontend/dashboard
npm ci
npm start
```

The dashboard runs on `http://localhost:3000` by default.

## Verify the checkout

From the repository root, compile the backend Python files:

```powershell
python -m compileall -q backend
```

For the dashboard, run `npm ci` and `npm run build` from `frontend/dashboard`.
