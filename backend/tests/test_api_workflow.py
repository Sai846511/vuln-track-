from unittest.mock import AsyncMock, patch
from fastapi.testclient import TestClient
from app.main import app
from app.core import database as db_module
from tests.fake_db import FakeDatabase


def test_full_scan_risk_dashboard_and_report_workflow():
    fake_db = FakeDatabase()
    db_module.db_manager.db = fake_db
    client = TestClient(app)

    # 1. Register user without org, then run org setup
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Priya Nair",
            "email": "priya@cyberguard.edu",
            "password": "SecurePass123!",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]

    org_setup = client.post(
        "/api/v1/organizations/setup",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "name": "CyberGuard University Lab",
            "domain": "cyberguard.edu",
            "industry": "Education & Research",
        },
    )
    assert org_setup.status_code == 201
    token = org_setup.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Create authorized asset
    asset_res = client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "name": "Core Web Portal",
            "target": "example.org",
            "asset_type": "domain",
            "criticality": "critical",
            "exposure_level": "internet_facing",
            "owner_name": "Priya Nair",
            "environment": "production",
            "is_authorized": True,
        },
    )
    assert asset_res.status_code == 201
    asset_id = asset_res.json()["asset"]["id"]

    # 3. Initiate scan with mocked nmap/tcp output to verify storage & risk scoring pipeline
    mocked_scan_result = {
        "status": "completed",
        "scanner_engine": "nmap",
        "open_ports": [
            {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "version": "OpenSSH 8.2"},
            {"port": 443, "protocol": "tcp", "state": "open", "service": "https", "version": "nginx 1.24"},
        ],
        "duration_ms": 420,
        "raw_summary": "Nmap scan completed across 7 ports; 2 open ports found.",
    }
    with patch("app.routers.scans.execute_authorized_scan", new=AsyncMock(return_value=mocked_scan_result)), \
         patch("app.services.cve_service.lookup_nvd_cves_for_service", new=AsyncMock(return_value=[])):
        scan_res = client.post(
            "/api/v1/scans/initiate",
            headers=headers,
            json={"asset_id": asset_id, "scan_profile": "service_version", "authorization_confirmed": True},
        )
    assert scan_res.status_code == 201
    scan_data = scan_res.json()["scan"]
    assert scan_data["status"] == "completed"
    assert scan_data["findings_count"] == 2

    # 4. Verify vulnerabilities sorted by risk_score descending
    vulns_res = client.get("/api/v1/vulnerabilities", headers=headers)
    assert vulns_res.status_code == 200
    vulns = vulns_res.json()["vulnerabilities"]
    assert len(vulns) == 2
    assert vulns[0]["risk_score"] >= vulns[1]["risk_score"]

    # 5. Verify dashboard reflects MongoDB data
    dash = client.get("/api/v1/dashboard/summary", headers=headers)
    assert dash.status_code == 200
    metrics = dash.json()["metrics"]
    assert metrics["total_assets"] == 1
    assert metrics["total_scans"] == 1
    assert metrics["total_vulnerabilities"] == 2

    # 6. Generate and download CSV + PDF reports
    rep_csv = client.post(
        "/api/v1/reports/generate",
        headers=headers,
        json={"title": "Weekly Risk Report", "report_type": "risk_prioritized", "format": "csv"},
    )
    assert rep_csv.status_code == 201
    csv_id = rep_csv.json()["report"]["id"]
    csv_dl = client.get(f"/api/v1/reports/{csv_id}/download", headers=headers)
    assert csv_dl.status_code == 200
    assert "Risk Score" in csv_dl.text

    rep_pdf = client.post(
        "/api/v1/reports/generate",
        headers=headers,
        json={"title": "Executive PDF Report", "report_type": "risk_prioritized", "format": "pdf"},
    )
    assert rep_pdf.status_code == 201
    pdf_id = rep_pdf.json()["report"]["id"]
    pdf_dl = client.get(f"/api/v1/reports/{pdf_id}/download", headers=headers)
    assert pdf_dl.status_code == 200
    assert pdf_dl.content[:4] == b"%PDF"
