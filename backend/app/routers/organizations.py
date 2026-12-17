from datetime import datetime, timezone
import re
import uuid
from fastapi import APIRouter, Depends, HTTPException, status
from app.core.database import get_database
from app.core.security import (
    create_access_token,
    get_current_org_user,
    get_current_user,
    hash_password,
    require_roles,
)
from app.schemas.models import (
    OrganizationCreateRequest,
    OrganizationMemberCreateRequest,
    OrganizationMemberRoleUpdate,
)

router = APIRouter(prefix="/organizations", tags=["Organizations"])


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or f"org-{uuid.uuid4().hex[:6]}"


@router.post("/setup", status_code=status.HTTP_201_CREATED)
async def setup_organization(payload: OrganizationCreateRequest, current_user: dict = Depends(get_current_user)):
    db = get_database()
    if current_user.get("organization_id"):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User already belongs to an organization.")

    now = datetime.now(timezone.utc).isoformat()
    org_id = f"org_{uuid.uuid4().hex[:12]}"
    base_slug = _slugify(payload.name)
    slug = base_slug
    if await db.organizations.find_one({"slug": slug}):
        slug = f"{base_slug}-{uuid.uuid4().hex[:4]}"

    org_doc = {
        "id": org_id,
        "name": payload.name.strip(),
        "slug": slug,
        "domain": payload.domain.strip().lower(),
        "industry": payload.industry.strip(),
        "plan": "enterprise_trial",
        "created_by": current_user["id"],
        "created_at": now,
    }
    await db.organizations.insert_one(org_doc)
    await db.users.update_one(
        {"id": current_user["id"]},
        {"$set": {"organization_id": org_id, "role": "org_admin"}},
    )

    updated_user = await db.users.find_one({"id": current_user["id"]}, {"_id": 0, "password_hash": 0})
    token = create_access_token({"sub": current_user["id"], "org_id": org_id, "role": "org_admin"})
    safe_org = {k: v for k, v in org_doc.items() if k != "_id"}
    return {"access_token": token, "organization": safe_org, "user": updated_user}


@router.get("/current")
async def get_current_organization(current_user: dict = Depends(get_current_org_user)):
    db = get_database()
    org = await db.organizations.find_one({"id": current_user["organization_id"]}, {"_id": 0})
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")
    return {"organization": org}


@router.get("/members")
async def list_organization_members(current_user: dict = Depends(get_current_org_user)):
    db = get_database()
    cursor = db.users.find(
        {"organization_id": current_user["organization_id"]},
        {"_id": 0, "password_hash": 0},
    ).sort("created_at", 1)
    members = await cursor.to_list(length=200)
    return {"members": members}


@router.post("/members", status_code=status.HTTP_201_CREATED)
async def add_organization_member(
    payload: OrganizationMemberCreateRequest,
    current_user: dict = Depends(require_roles(["org_admin"])),
):
    db = get_database()
    email = payload.email.lower().strip()
    if await db.users.find_one({"email": email}):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="A user with this email already exists.")

    now = datetime.now(timezone.utc).isoformat()
    member_doc = {
        "id": f"usr_{uuid.uuid4().hex[:12]}",
        "email": email,
        "full_name": payload.full_name.strip(),
        "password_hash": hash_password(payload.password),
        "role": payload.role,
        "organization_id": current_user["organization_id"],
        "job_title": payload.job_title.strip(),
        "is_active": True,
        "created_at": now,
    }
    await db.users.insert_one(member_doc)
    safe_member = {k: v for k, v in member_doc.items() if k not in {"password_hash", "_id"}}
    return {"member": safe_member}


@router.patch("/members/{member_id}/role")
async def update_member_role(
    member_id: str,
    payload: OrganizationMemberRoleUpdate,
    current_user: dict = Depends(require_roles(["org_admin"])),
):
    db = get_database()
    if member_id == current_user["id"] and payload.role != "org_admin":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot demote your own admin role.")

    res = await db.users.update_one(
        {"id": member_id, "organization_id": current_user["organization_id"]},
        {"$set": {"role": payload.role}},
    )
    if res.matched_count == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization member not found.")
    updated = await db.users.find_one(
        {"id": member_id, "organization_id": current_user["organization_id"]},
        {"_id": 0, "password_hash": 0},
    )
    return {"member": updated}
