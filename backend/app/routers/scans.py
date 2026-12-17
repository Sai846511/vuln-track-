from datetime import datetime, timezone
import uuid
from fastapi import APIRouter, Depends, HTTPException, status
from app.core.database import get_database
from app.core.security import get_current_org_user, require_roles
from app.schemas.models import ScanInitiateRequest
from app.services.cve_service import map_ports_to_findings
from app.services.nmap_scanner import execute_authorized_scan
from app.services.risk_engine import calculate_risk_score

router = APIRouter(prefix="/scans", tags=["Vulnerability Scanning"])


@router.get("")
async def list_scans(current_user: dict = Depends(get_current_org_user)):
    db = get_database()
    scans = (
        await db.scans.find({"organization_id": current_user["organization_id"]}, {"_id": 0})
        .sort("started_at", -1)
        .to_list(length=300)
    )
    return {"scans": scans}


@router.get("/{scan_id}")
async def get_scan_detail(scan_id: str, current_user: dict = Depends(get_current_org_user)):
    db = get_database()
    scan = await db.scans.find_one(
        {"id": scan_id, "organization_id": current_user["organization_id"]}, {"_id": 0}
    )
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")

    findings = (
        await db.vulnerabilities.find(
            {"scan_id": scan_id, "organization_id": current_user["organization_id"]}, {"_id": 0}
        )
        .sort("risk_score", -1)
        .to_list(length=200)
    )
    return {"scan": scan, "findings": findings}


@router.post("/initiate", status_code=status.HTTP_201_CREATED)
async def initiate_scan(
    payload: ScanInitiateRequest,
    current_user: dict = Depends(require_roles(["org_admin", "analyst"])),
):
    if not payload.authorization_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit authorization confirmation is required before initiating a scan.",
        )

    db = get_database()
    asset = await db.assets.find_one(
        {"id": payload.asset_id, "organization_id": current_user["organization_id"]}, {"_id": 0}
    )
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target asset not found in your organization.")
    if not asset.get("is_authorized", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Scanning blocked: Asset is not marked as authorized for security testing.",
        )

    scan_id = f"scn_{uuid.uuid4().hex[:12]}"
    started_at = datetime.now(timezone.utc).isoformat()
    scan_doc = {
        "id": scan_id,
        "organization_id": current_user["organization_id"],
        "asset_id": asset["id"],
        "asset_name": asset["name"],
        "target": asset["target"],
        "scan_profile": payload.scan_profile,
        "status": "running",
        "scanner_engine": "pending",
        "initiated_by": current_user["id"],
        "initiated_by_name": current_user["full_name"],
        "started_at": started_at,
        "completed_at": None,
        "duration_ms": 0,
        "open_ports": [],
        "findings_count": 0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "error_message": None,
        "raw_summary": "Scan initiated.",
    }
    await db.scans.insert_one(scan_doc)

    try:
        result = await execute_authorized_scan(asset["target"], payload.scan_profile)
        open_ports = result["open_ports"]
        raw_findings = await map_ports_to_findings(open_ports)

        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        now_ts = datetime.now(timezone.utc).isoformat()
        stored_vulns = []

        for item in raw_findings:
            risk_score, risk_tier, reason, breakdown = calculate_risk_score(
                severity=item["severity"],
                cvss_score=item.get("cvss_score"),
                exploitability_score=item.get("exploitability_score"),
                asset_criticality=asset["criticality"],
                exposure_level=asset["exposure_level"],
            )
            tier_key = risk_tier.lower()
            if tier_key in counts:
                counts[tier_key] += 1

            vuln_doc = {
                "id": f"vln_{uuid.uuid4().hex[:12]}",
                "organization_id": current_user["organization_id"],
                "asset_id": asset["id"],
                "asset_name": asset["name"],
                "asset_target": asset["target"],
                "scan_id": scan_id,
                "cve_id": item["cve_id"],
                "title": item["title"],
                "description": item["description"],
                "port": item["port"],
                "protocol": item["protocol"],
                "service_name": item["service_name"],
                "detected_version": item["detected_version"],
                "severity": item["severity"],
                "cvss_score": breakdown["effective_cvss"],
                "exploitability_score": breakdown["effective_exploitability"],
                "asset_criticality": asset["criticality"],
                "exposure_level": asset["exposure_level"],
                "risk_score": risk_score,
                "risk_tier": risk_tier,
                "prioritization_reason": reason,
                "score_breakdown": breakdown,
                "remediation": item["remediation"],
                "status": "open",
                "history": [
                    {
                        "timestamp": now_ts,
                        "actor": current_user["full_name"],
                        "action": "discovered",
                        "note": f"Discovered during {payload.scan_profile} scan ({result['scanner_engine']}).",
                    }
                ],
                "first_seen_at": now_ts,
                "last_seen_at": now_ts,
                "updated_at": now_ts,
            }
            stored_vulns.append(vuln_doc)

        if stored_vulns:
            await db.vulnerabilities.insert_many(stored_vulns)

        completed_at = datetime.now(timezone.utc).isoformat()
        update_fields = {
            "status": "completed",
            "scanner_engine": result["scanner_engine"],
            "completed_at": completed_at,
            "duration_ms": result["duration_ms"],
            "open_ports": open_ports,
            "findings_count": len(stored_vulns),
            "critical_count": counts["critical"],
            "high_count": counts["high"],
            "medium_count": counts["medium"],
            "low_count": counts["low"],
            "raw_summary": result["raw_summary"],
        }
        await db.scans.update_one({"id": scan_id}, {"$set": update_fields})
        await db.assets.update_one({"id": asset["id"]}, {"$set": {"last_scanned_at": completed_at, "updated_at": completed_at}})

    except TimeoutError as exc:
        await db.scans.update_one(
            {"id": scan_id},
            {
                "$set": {
                    "status": "timeout",
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                    "error_message": str(exc),
                    "raw_summary": "Scan timed out before completion.",
                }
            },
        )
    except Exception as exc:
        await db.scans.update_one(
            {"id": scan_id},
            {
                "$set": {
                    "status": "failed",
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                    "error_message": str(exc),
                    "raw_summary": f"Scan failed: {exc}",
                }
            },
        )

    final_scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    return {"scan": final_scan}
