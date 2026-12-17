from typing import Optional
from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from pymongo import ASCENDING, DESCENDING
from app.core.config import get_settings


class DatabaseManager:
    client: Optional[AsyncIOMotorClient] = None
    db: Optional[AsyncIOMotorDatabase] = None


db_manager = DatabaseManager()


async def connect_to_mongo() -> None:
    settings = get_settings()
    db_manager.client = AsyncIOMotorClient(settings.MONGODB_URI, serverSelectionTimeoutMS=5000)
    db_manager.db = db_manager.client[settings.MONGODB_DB_NAME]
    await ensure_indexes(db_manager.db)


async def close_mongo_connection() -> None:
    if db_manager.client is not None:
        db_manager.client.close()
        db_manager.client = None
        db_manager.db = None


async def ensure_indexes(db: AsyncIOMotorDatabase) -> None:
    await db.organizations.create_index([("id", ASCENDING)], unique=True)
    await db.organizations.create_index([("slug", ASCENDING)], unique=True)

    await db.users.create_index([("id", ASCENDING)], unique=True)
    await db.users.create_index([("email", ASCENDING)], unique=True)
    await db.users.create_index([("organization_id", ASCENDING)])

    await db.assets.create_index([("id", ASCENDING)], unique=True)
    await db.assets.create_index([("organization_id", ASCENDING), ("target", ASCENDING)], unique=True)

    await db.scans.create_index([("id", ASCENDING)], unique=True)
    await db.scans.create_index([("organization_id", ASCENDING), ("started_at", DESCENDING)])

    await db.vulnerabilities.create_index([("id", ASCENDING)], unique=True)
    await db.vulnerabilities.create_index([("organization_id", ASCENDING), ("risk_score", DESCENDING)])
    await db.vulnerabilities.create_index([("organization_id", ASCENDING), ("asset_id", ASCENDING)])
    await db.vulnerabilities.create_index([("organization_id", ASCENDING), ("status", ASCENDING)])

    await db.reports.create_index([("id", ASCENDING)], unique=True)
    await db.reports.create_index([("organization_id", ASCENDING), ("created_at", DESCENDING)])


def get_database() -> AsyncIOMotorDatabase:
    if db_manager.db is None:
        raise RuntimeError("Database connection has not been initialized.")
    return db_manager.db
