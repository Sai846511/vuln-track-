from datetime import datetime, timezone
from typing import Optional
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, status
from app.core.config import get_settings
from app.core.database import get_database
from app.core.security import get_current_org_user, require_roles
from app.schemas.models import AssetCreateRequest, AssetUpdateRequest
from app.services.nmap_scanner import validate_scan_target

router = APIRouter(prefix="/assets", tags=["Assets"])


@router.get("")
async def list_assets(
    search: Optional[str] = Query(default=None),
    criticality: Optional[str] = Query(default=None),
    asset_type: Optional[str] = Query(default=None),
    current_user: dict = Depends(get_current_org_user),
):
    db = get_database()
    query = {"organization_id": current_user["organization_id"]}
    if criticality and criticality != "all":
        query["criticality"] = criticality
    if asset_type and asset_type != "all":
        query["asset_type"] = asset_type
    if search:
        pattern = {"$regex": search.strip(), "$options": "i"}
        query["$or"] = [{"name": pattern}, {"target": pattern}, {"owner_name": pattern}]

    assets = await db.assets.find(query, {"_id": 0}).sort("created_at", -1).to_list(length=500)

    # Enrich each asset with live open vulnerability counts from MongoDB
    vuln_pipeline = [
        {"$match": {"organization_id": current_user["organization_id"], "status": {"$in": ["open", "in_progress"]}}},
        {"$group": {"_id": "$asset_id", "open_count": {"$sum": 1}, "max_risk": {"$max": "$risk_score"}}},
    ]
    vuln_stats = await db.vulnerabilities.aggregate(vuln_pipeline).to_list(length=500)
    stats_map = {item["_id"]: item for item in vuln_stats}

    for asset in assets:
        st = stats_map.get(asset["id"], {})
        asset["open_vulnerabilities"] = st.get("open_count", 0)
        asset["highest_risk_score"] = round(float(st.get("max_risk", 0.0)), 1)

    return {"assets": assets}


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_asset(
    payload: AssetCreateRequest,
    current_user: dict = Depends(require_roles(["org_admin", "analyst"])),
):
    db = get_database()
    settings = get_settings()
    try:
        validated_target = validate_scan_target(
            payload.target, allow_private_networks=settings.ENABLE_PRIVATE_NETWORK_SCANS
        )
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err))

    existing = await db.assets.find_one(
        {"organization_id": current_user["organization_id"], "target": validated_target}
    )
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="This target is already registered in your organization.")

    now = datetime.now(timezone.utc).isoformat()
    asset_doc = {
        "id": f"ast_{uuid.uuid4().hex[:12]}",
        "organization_id": current_user["organization_id"],
        "name": payload.name.strip(),
        "target": validated_target,
        "asset_type": payload.asset_type,
        "criticality": payload.criticality,
        "exposure_level": payload.exposure_level,
        "owner_name": payload.owner_name.strip(),
        "environment": payload.environment,
        "is_authorized": payload.is_authorized,
        "authorization_note": (payload.authorization_note or "").strip(),
        "tags": [t.strip() for t in payload.tags if t.strip()],
        "last_scanned_at": None,
        "created_by": current_user["id"],
        "created_at": now,
        "updated_at": now,
    }
    await db.assets.insert_one(asset_doc)
    safe_asset = {k: v for k, v in asset_doc.items() if k != "_id"}
    safe_asset["open_vulnerabilities"] = 0
    safe_asset["highest_risk_score"] = 0.0
    return {"asset": safe_asset}


@router.get("/{asset_id}")
async def get_asset(asset_id: str, current_user: dict = Depends(get_current_org_user)):
    db = get_database()
    asset = await db.assets.find_one(
        {"id": asset_id, "organization_id": current_user["organization_id"]}, {"_id": 0}
    )
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    return {"asset": asset}


@router.patch("/{asset_id}")
async def update_asset(
    asset_id: str,
    payload: AssetUpdateRequest,
    current_user: dict = Depends(require_roles(["org_admin", "analyst"])),
):
    db = get_database()
    settings = get_settings()
    existing = await db.assets.find_one({"id": asset_id, "organization_id": current_user["organization_id"]})
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    updates = {"updated_at": datetime.now(timezone.utc).isoformat()}
    for field in ("name", "asset_type", "criticality", "exposure_level", "owner_name", "environment", "is_authorized", "authorization_note", "tags"):
        val = getattr(payload, field)
        if val is not None:
            updates[field] = val.strip() if isinstance(val, str) else val

    if payload.target is not None:
        try:
            updates["target"] = validate_scan_target(
                payload.target, allow_private_networks=settings.ENABLE_PRIVATE_NETWORK_SCANS
            )
        except ValueError as err:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err))

    await db.assets.update_one(
        {"id": asset_id, "organization_id": current_user["organization_id"]},
        {"$set": updates},
    )
    updated = await db.assets.find_one(
        {"id": asset_id, "organization_id": current_user["organization_id"]}, {"_id": 0}
    )
    return {"asset": updated}


@router.delete("/{asset_id}")
async def delete_asset(
    asset_id: str,
    current_user: dict = Depends(require_roles(["org_admin", "analyst"])),
):
    db = get_database()
    res = await db.assets.delete_one({"id": asset_id, "organization_id": current_user["organization_id"]})
    if res.deleted_count == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    await db.vulnerabilities.delete_many({"asset_id": asset_id, "organization_id": current_user["organization_id"]})
    await db.scans.delete_many({"asset_id": asset_id, "organization_id": current_user["organization_id"]})
    return {"message": "Asset and associated scan/vulnerability records deleted."}
