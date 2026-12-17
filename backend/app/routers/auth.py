from datetime import datetime, timezone
import uuid
import re
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from app.core.database import get_database
from app.core.security import (
    create_access_token,
    get_current_user,
    hash_password,
    verify_password,
)
from app.schemas.models import (
    PasswordChangeRequest,
    ProfileUpdateRequest,
    UserLoginRequest,
    UserRegisterRequest,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or f"org-{uuid.uuid4().hex[:6]}"


def _set_session_cookie(response: Response, request: Request, token: str) -> None:
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(
        key="vulntrack_session",
        value=token,
        httponly=True,
        secure=is_https,
        samesite="none" if is_https else "lax",
        max_age=7200,
        path="/",
    )


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register_user(payload: UserRegisterRequest, request: Request, response: Response):
    db = get_database()
    email = payload.email.lower().strip()
    existing = await db.users.find_one({"email": email})
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists.")

    now = datetime.now(timezone.utc).isoformat()
    user_id = f"usr_{uuid.uuid4().hex[:12]}"
    organization_doc = None
    organization_id = None
    role = "org_admin"

    if payload.organization_name:
        org_id = f"org_{uuid.uuid4().hex[:12]}"
        base_slug = _slugify(payload.organization_name)
        slug = base_slug
        if await db.organizations.find_one({"slug": slug}):
            slug = f"{base_slug}-{uuid.uuid4().hex[:4]}"
        organization_doc = {
            "id": org_id,
            "name": payload.organization_name.strip(),
            "slug": slug,
            "domain": email.split("@")[-1],
            "industry": "Cybersecurity & Cloud",
            "plan": "enterprise_trial",
            "created_by": user_id,
            "created_at": now,
        }
        await db.organizations.insert_one(organization_doc)
        organization_id = org_id

    user_doc = {
        "id": user_id,
        "email": email,
        "full_name": payload.full_name.strip(),
        "password_hash": hash_password(payload.password),
        "role": role,
        "organization_id": organization_id,
        "job_title": payload.job_title or "Security Administrator",
        "is_active": True,
        "created_at": now,
    }
    await db.users.insert_one(user_doc)

    token = create_access_token({"sub": user_id, "org_id": organization_id, "role": role})
    _set_session_cookie(response, request, token)

    safe_user = {k: v for k, v in user_doc.items() if k not in {"password_hash", "_id"}}
    safe_org = {k: v for k, v in organization_doc.items() if k != "_id"} if organization_doc else None
    return {"access_token": token, "token_type": "bearer", "user": safe_user, "organization": safe_org}


@router.post("/login")
async def login_user(payload: UserLoginRequest, request: Request, response: Response):
    db = get_database()
    email = payload.email.lower().strip()
    user = await db.users.find_one({"email": email})
    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")
    if not user.get("is_active", True):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled.")

    token = create_access_token(
        {"sub": user["id"], "org_id": user.get("organization_id"), "role": user.get("role")}
    )
    _set_session_cookie(response, request, token)

    org = None
    if user.get("organization_id"):
        org = await db.organizations.find_one({"id": user["organization_id"]}, {"_id": 0})

    safe_user = {k: v for k, v in user.items() if k not in {"password_hash", "_id"}}
    return {"access_token": token, "token_type": "bearer", "user": safe_user, "organization": org}


@router.post("/logout")
async def logout_user(response: Response):
    response.delete_cookie(key="vulntrack_session", path="/")
    return {"message": "Logged out successfully."}


@router.get("/session")
async def restore_session(current_user: dict = Depends(get_current_user)):
    db = get_database()
    org = None
    if current_user.get("organization_id"):
        org = await db.organizations.find_one({"id": current_user["organization_id"]}, {"_id": 0})
    token = create_access_token(
        {"sub": current_user["id"], "org_id": current_user.get("organization_id"), "role": current_user.get("role")}
    )
    return {"access_token": token, "token_type": "bearer", "user": current_user, "organization": org}


@router.get("/me")
async def get_profile(current_user: dict = Depends(get_current_user)):
    db = get_database()
    org = None
    if current_user.get("organization_id"):
        org = await db.organizations.find_one({"id": current_user["organization_id"]}, {"_id": 0})
    return {"user": current_user, "organization": org}


@router.patch("/me")
async def update_profile(payload: ProfileUpdateRequest, current_user: dict = Depends(get_current_user)):
    db = get_database()
    updates = {}
    if payload.full_name is not None:
        updates["full_name"] = payload.full_name.strip()
    if payload.job_title is not None:
        updates["job_title"] = payload.job_title.strip()
    if updates:
        await db.users.update_one({"id": current_user["id"]}, {"$set": updates})
    updated = await db.users.find_one({"id": current_user["id"]}, {"_id": 0, "password_hash": 0})
    return {"user": updated}


@router.post("/change-password")
async def change_password(payload: PasswordChangeRequest, current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_record = await db.users.find_one({"id": current_user["id"]})
    if not user_record or not verify_password(payload.current_password, user_record.get("password_hash", "")):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect.")
    await db.users.update_one(
        {"id": current_user["id"]},
        {"$set": {"password_hash": hash_password(payload.new_password)}},
    )
    return {"message": "Password updated successfully."}
