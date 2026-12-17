from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from app.core.database import get_database
from app.core.security import get_current_org_user, require_roles
from app.schemas.models import VulnerabilityStatusUpdateRequest

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities & Prioritization"])


@router.get("")
async def list_vulnerabilities(
    search: Optional[str] = Query(default=None),
    risk_tier: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    asset_id: Optional[str] = Query(default=None),
    sort_by: str = Query(default="risk_score"),
    current_user: dict = Depends(get_current_org_user),
):
    db = get_database()
    query = {"organization_id": current_user["organization_id"]}

    if risk_tier and risk_tier != "all":
        query["risk_tier"] = risk_tier
    if severity and severity != "all":
        query["severity"] = severity.lower()
    if status_filter and status_filter != "all":
        query["status"] = status_filter
    if asset_id and asset_id != "all":
        query["asset_id"] = asset_id
    if search:
        pattern = {"$regex": search.strip(), "$options": "i"}
        query["$or"] = [
            {"title": pattern},
            {"cve_id": pattern},
            {"asset_name": pattern},
            {"asset_target": pattern},
            {"service_name": pattern},
        ]

    sort_field = "risk_score" if sort_by not in {"cvss_score", "first_seen_at", "risk_score"} else sort_by
    vulns = (
        await db.vulnerabilities.find(query, {"_id": 0})
        .sort(sort_field, -1)
        .to_list(length=500)
    )
    return {"vulnerabilities": vulns}


@router.get("/{vuln_id}")
async def get_vulnerability(vuln_id: str, current_user: dict = Depends(get_current_org_user)):
    db = get_database()
    vuln = await db.vulnerabilities.find_one(
        {"id": vuln_id, "organization_id": current_user["organization_id"]}, {"_id": 0}
    )
    if not vuln:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found.")
    return {"vulnerability": vuln}


@router.patch("/{vuln_id}/status")
async def update_vulnerability_status(
    vuln_id: str,
    payload: VulnerabilityStatusUpdateRequest,
    current_user: dict = Depends(require_roles(["org_admin", "analyst"])),
):
    db = get_database()
    existing = await db.vulnerabilities.find_one(
        {"id": vuln_id, "organization_id": current_user["organization_id"]}
    )
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found.")

    now = datetime.now(timezone.utc).isoformat()
    history_entry = {
        "timestamp": now,
        "actor": current_user["full_name"],
        "action": f"status -> {payload.status}",
        "note": payload.note or f"Status updated from {existing.get('status')} to {payload.status}.",
    }

    await db.vulnerabilities.update_one(
        {"id": vuln_id, "organization_id": current_user["organization_id"]},
        {
            "$set": {"status": payload.status, "updated_at": now},
            "$push": {"history": history_entry},
        },
    )
    updated = await db.vulnerabilities.find_one(
        {"id": vuln_id, "organization_id": current_user["organization_id"]}, {"_id": 0}
    )
    return {"vulnerability": updated}
