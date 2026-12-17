from datetime import datetime, timezone
import uuid
from fastapi import APIRouter, Depends, HTTPException, Response, status
from app.core.database import get_database
from app.core.security import get_current_org_user, require_roles
from app.schemas.models import ReportGenerateRequest
from app.services.report_generator import generate_csv_report, generate_pdf_report

router = APIRouter(prefix="/reports", tags=["Reporting"])


async def _query_report_rows(db, org_id: str, report_type: str, severity_filter=None, asset_id=None):
    if report_type == "scan_history":
        query = {"organization_id": org_id}
        if asset_id:
            query["asset_id"] = asset_id
        return await db.scans.find(query, {"_id": 0}).sort("started_at", -1).to_list(length=500)

    query = {"organization_id": org_id}
    if severity_filter:
        query["severity"] = {"$in": [s.lower() for s in severity_filter]}
    if asset_id:
        query["asset_id"] = asset_id

    sort_key = "asset_name" if report_type == "asset_wise" else "risk_score"
    sort_dir = 1 if report_type == "asset_wise" else -1
    return await db.vulnerabilities.find(query, {"_id": 0}).sort(sort_key, sort_dir).to_list(length=500)


@router.get("")
async def list_reports(current_user: dict = Depends(get_current_org_user)):
    db = get_database()
    reports = (
        await db.reports.find({"organization_id": current_user["organization_id"]}, {"_id": 0})
        .sort("created_at", -1)
        .to_list(length=100)
    )
    return {"reports": reports}


@router.post("/generate", status_code=status.HTTP_201_CREATED)
async def create_report(
    payload: ReportGenerateRequest,
    current_user: dict = Depends(require_roles(["org_admin", "analyst", "viewer"])),
):
    db = get_database()
    org_id = current_user["organization_id"]
    rows = await _query_report_rows(db, org_id, payload.report_type, payload.severity_filter, payload.asset_id)

    report_doc = {
        "id": f"rep_{uuid.uuid4().hex[:12]}",
        "organization_id": org_id,
        "title": payload.title.strip(),
        "report_type": payload.report_type,
        "format": payload.format,
        "generated_by": current_user["id"],
        "generated_by_name": current_user["full_name"],
        "filters_applied": {
            "severity_filter": payload.severity_filter or [],
            "asset_id": payload.asset_id,
        },
        "summary_metrics": {
            "record_count": len(rows),
        },
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    await db.reports.insert_one(report_doc)
    safe_report = {k: v for k, v in report_doc.items() if k != "_id"}
    return {"report": safe_report}


@router.get("/{report_id}/download")
async def download_report(report_id: str, current_user: dict = Depends(get_current_org_user)):
    db = get_database()
    org_id = current_user["organization_id"]
    report = await db.reports.find_one({"id": report_id, "organization_id": org_id}, {"_id": 0})
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    org = await db.organizations.find_one({"id": org_id}, {"_id": 0})
    org_name = org.get("name", "Organization") if org else "Organization"
    filters = report.get("filters_applied", {})
    rows = await _query_report_rows(
        db,
        org_id,
        report["report_type"],
        filters.get("severity_filter"),
        filters.get("asset_id"),
    )

    if report["format"] == "csv":
        content = generate_csv_report(report["report_type"], rows)
        return Response(
            content=content,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{report["id"]}.csv"'},
        )

    pdf_bytes = generate_pdf_report(org_name, report["title"], report["report_type"], rows)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{report["id"]}.pdf"'},
    )
