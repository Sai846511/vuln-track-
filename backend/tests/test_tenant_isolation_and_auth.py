from fastapi.testclient import TestClient
from app.main import app
from app.core import database as db_module
from tests.fake_db import FakeDatabase


def _setup_test_client():
    fake_db = FakeDatabase()
    db_module.db_manager.db = fake_db
    return TestClient(app), fake_db


def test_multi_tenant_isolation_and_rbac():
    client, _ = _setup_test_client()

    # Org A Admin registers
    reg_a = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Alice Admin",
            "email": "alice@alpha-sec.io",
            "password": "Password123!",
            "organization_name": "Alpha Security",
        },
    )
    assert reg_a.status_code == 201
    token_a = reg_a.json()["access_token"]

    # Org B Admin registers
    reg_b = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Bob Admin",
            "email": "bob@beta-sec.io",
            "password": "Password123!",
            "organization_name": "Beta Security",
        },
    )
    assert reg_b.status_code == 201
    token_b = reg_b.json()["access_token"]

    # Org A creates an asset
    asset_res = client.post(
        "/api/v1/assets",
        headers={"Authorization": f"Bearer {token_a}"},
        json={
            "name": "Alpha Gateway",
            "target": "example.com",
            "asset_type": "domain",
            "criticality": "critical",
            "exposure_level": "internet_facing",
            "owner_name": "Alice Admin",
            "environment": "production",
            "is_authorized": True,
        },
    )
    assert asset_res.status_code == 201
    asset_id = asset_res.json()["asset"]["id"]

    # Org B cannot see or access Org A's asset
    list_b = client.get("/api/v1/assets", headers={"Authorization": f"Bearer {token_b}"})
    assert list_b.status_code == 200
    assert len(list_b.json()["assets"]) == 0

    cross_get = client.get(f"/api/v1/assets/{asset_id}", headers={"Authorization": f"Bearer {token_b}"})
    assert cross_get.status_code == 404

    # Org A adds a Viewer member; Viewer cannot create assets
    add_viewer = client.post(
        "/api/v1/organizations/members",
        headers={"Authorization": f"Bearer {token_a}"},
        json={
            "full_name": "Victor Viewer",
            "email": "victor@alpha-sec.io",
            "password": "Password123!",
            "role": "viewer",
        },
    )
    assert add_viewer.status_code == 201

    login_viewer = client.post(
        "/api/v1/auth/login",
        json={"email": "victor@alpha-sec.io", "password": "Password123!"},
    )
    viewer_token = login_viewer.json()["access_token"]

    forbidden_create = client.post(
        "/api/v1/assets",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={
            "name": "Unauthorized Attempt",
            "target": "iana.org",
            "asset_type": "domain",
            "criticality": "low",
            "exposure_level": "internal",
            "owner_name": "Victor",
            "is_authorized": True,
        },
    )
    assert forbidden_create.status_code == 403
