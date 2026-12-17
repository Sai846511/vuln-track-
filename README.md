# VulnTrack SaaS

**Multi-Tenant Vulnerability Management and Risk-Based Prioritization Platform**

VulnTrack SaaS is a full-stack cybersecurity platform designed for multi-tenant organizations to register authorized assets, execute authorized service and vulnerability scans (Nmap / TCP inspector), correlate CVEs, prioritize findings using a transparent multi-factor risk engine, track remediation lifecycles, and export audit-ready PDF and CSV reports.

---

## Architecture Overview

- **Frontend (`/src`)**: React 19, Vite, Tailwind CSS, Chart.js (`react-chartjs-2`), React Router, Lucide Icons.
- **Python Backend (`/backend`)**: FastAPI, Pydantic v2, Motor/PyMongo (MongoDB), JWT (`python-jose`), bcrypt (`passlib`), Nmap subprocess XML parser, ReportLab PDF & CSV generator, `pytest` test suite.
- **Integrated Node/Express Preview Server (`/server`, `/server.ts`)**: Serves the React SPA and mirrors the complete `/api/v1/*` REST contract on port `3000` with persistent collection storage, `bcryptjs`, `jsonwebtoken`, `pdfkit` PDF/CSV exports, and authorized Nmap/TCP port inspection.

---

## Project Structure

```text
├── backend/                    # Python FastAPI + MongoDB + Nmap backend
│   ├── app/
│   │   ├── core/               # Config, MongoDB connection/indexes, JWT & RBAC security
│   │   ├── routers/            # auth, organizations, assets, scans, vulnerabilities, dashboard, reports
│   │   ├── schemas/            # Pydantic request/response models
│   │   ├── services/           # nmap_scanner, cve_service, risk_engine, report_generator
│   │   └── main.py             # FastAPI entry point
│   ├── tests/                  # Pytest unit & integration tests
│   └── requirements.txt
├── server/                     # Express API backend modules for port 3000 runtime
├── src/                        # React + Vite + Chart.js SaaS frontend
│   ├── api/                    # API client & binary report downloader
│   ├── components/             # LayoutShell, SeverityTag
│   ├── context/                # AuthContext (in-memory JWT + HttpOnly cookie), ToastContext
│   ├── pages/                  # Login, Register, OrgSetup, Dashboard, Assets, Scans, Vulnerabilities, RiskPrioritization, ScanHistory, ScanDetail, Reports, Settings
│   └── types/
├── start_backend.bat           # Windows FastAPI startup script
├── start_frontend.bat          # Windows Vite frontend startup script
├── .env.example
└── package.json
```

---

## Risk-Based Prioritization Algorithm

Each vulnerability is scored on a transparent `0 – 100` scale:
1. **CVSS Base Score (45 pts max)**: `(cvss_score / 10) * 45`
2. **Exploitability Factor (25 pts max)**: `(exploitability_score / 10) * 25`
3. **Asset Criticality (18 pts max)**: Critical (`18`), High (`13`), Medium (`8`), Low (`3`)
4. **Network Exposure (12 pts max)**: Internet Facing (`12`), DMZ (`9`), Internal (`5`), Isolated (`1`)

Tiers: **Critical** (`>= 80`), **High** (`60 – 79.9`), **Medium** (`35 – 59.9`), **Low** (`< 35`).

---

## Windows Setup & Running Instructions

### Option A: Python FastAPI + MongoDB + React (Recommended Production/Review Stack)

1. **Install Prerequisites on Windows**:
   - Python 3.11+
   - Node.js 20+
   - MongoDB Community Server (running on `mongodb://localhost:27017`, or MongoDB Atlas URI)
   - Nmap for Windows (`https://nmap.org/download.html` — ensure `nmap` is added to `PATH`)

2. **Configure Environment**:
   Copy `.env.example` to `.env` and `backend/.env`. For standalone FastAPI + Vite dev mode, set `VITE_API_BASE_URL=http://localhost:8000/api/v1`.

3. **Start MongoDB**:
   Ensure the `MongoDB` Windows Service is running (`net start MongoDB`).

4. **Start FastAPI Backend** (or double-click `start_backend.bat`):
   ```bat
   cd backend
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
   ```
   FastAPI interactive Swagger API documentation is available at `http://localhost:8000/docs`.

5. **Start React Frontend** (or double-click `start_frontend.bat`):
   ```bat
   npm install
   npx vite --port=3000 --host=0.0.0.0
   ```

### Option B: Integrated Full-Stack Mode (Single Port 3000)

```bash
npm install
npm run dev
```

---

## Running Tests

### Python Backend Tests (`pytest`)
```bash
cd backend
pytest -v
```

### Integrated API & Security Tests (`node --test`)
```bash
npx tsx --test server/tests/integration.test.ts
```

---

## REST API Endpoints (`/api/v1`)

| Module | Endpoint | Description |
| --- | --- | --- |
| Auth | `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/session`, `PATCH /auth/me`, `POST /auth/change-password` | User registration, login, session restore, profile & password management |
| Organizations | `POST /organizations/setup`, `GET /organizations/current`, `GET /organizations/members`, `POST /organizations/members`, `PATCH /organizations/members/{id}/role`, `POST /organizations/seed-lab` | Multi-tenant setup, RBAC member management, optional lab seed |
| Assets | `GET /assets`, `POST /assets`, `GET /assets/{id}`, `PATCH /assets/{id}`, `DELETE /assets/{id}` | Tenant-isolated asset inventory & authorization attestation |
| Scanning | `POST /scans/initiate`, `GET /scans`, `GET /scans/{id}` | Authorized Nmap/TCP scanning, target validation, scan history & details |
| Vulnerabilities | `GET /vulnerabilities`, `GET /vulnerabilities/{id}`, `PATCH /vulnerabilities/{id}/status` | Risk-sorted findings, search/filtering, status lifecycle & audit trail |
| Dashboard | `GET /dashboard/summary` | Live aggregated KPIs, risk distribution, trends, highest-risk assets |
| Reports | `GET /reports`, `POST /reports/generate`, `GET /reports/{id}/download` | PDF and CSV report generation & binary export |
