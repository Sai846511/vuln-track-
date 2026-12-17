from collections import defaultdict
from fastapi import APIRouter, Depends
from app.core.database import get_database
from app.core.security import get_current_org_user

router = APIRouter(prefix="/dashboard", tags=["Security Dashboard"])


@router.get("/summary")
async def get_dashboard_summary(current_user: dict = Depends(get_current_org_user)):
    db = get_database()
    org_id = current_user["organization_id"]

    total_assets = await db.assets.count_documents({"organization_id": org_id})
    total_scans = await db.scans.count_documents({"organization_id": org_id})

    vulns = await db.vulnerabilities.find({"organization_id": org_id}, {"_id": 0}).to_list(length=1000)
    active_vulns = [v for v in vulns if v.get("status") in {"open", "in_progress"}]

    tier_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    status_counts = {"open": 0, "in_progress": 0, "resolved": 0, "accepted_risk": 0}
    trend_buckets = defaultdict(lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0})
    asset_risk_map = {}

    for v in vulns:
        st = v.get("status", "open")
        if st in status_counts:
            status_counts[st] += 1

        tier = v.get("risk_tier", "Medium")
        if st in {"open", "in_progress"} and tier in tier_counts:
            tier_counts[tier] += 1

        day = str(v.get("first_seen_at", ""))[:10]
        if day:
            t_key = tier.lower()
            if t_key in trend_buckets[day]:
                trend_buckets[day][t_key] += 1

        aid = v.get("asset_id")
        if aid and st in {"open", "in_progress"}:
            entry = asset_risk_map.setdefault(
                aid,
                {
                    "asset_id": aid,
                    "asset_name": v.get("asset_name", ""),
                    "asset_target": v.get("asset_target", ""),
                    "max_risk_score": 0.0,
                    "avg_risk_score": 0.0,
                    "open_findings": 0,
                    "critical_findings": 0,
                    "_sum": 0.0,
                },
            )
            score = float(v.get("risk_score", 0.0))
            entry["max_risk_score"] = max(entry["max_risk_score"], score)
            entry["_sum"] += score
            entry["open_findings"] += 1
            if tier == "Critical":
                entry["critical_findings"] += 1

    highest_risk_assets = []
    for item in asset_risk_map.values():
        item["avg_risk_score"] = round(item["_sum"] / max(1, item["open_findings"]), 1)
        del item["_sum"]
        highest_risk_assets.append(item)

    highest_risk_assets.sort(key=lambda x: (x["max_risk_score"], x["open_findings"]), reverse=True)

    recent_scans = (
        await db.scans.find({"organization_id": org_id}, {"_id": 0})
        .sort("started_at", -1)
        .limit(6)
        .to_list(length=6)
    )

    trends = [
        {"date": day, **counts}
        for day, counts in sorted(trend_buckets.items())[-10:]
    ]

    return {
        "metrics": {
            "total_assets": total_assets,
            "total_scans": total_scans,
            "total_vulnerabilities": len(active_vulns),
            "all_time_vulnerabilities": len(vulns),
            "critical_vulnerabilities": tier_counts["Critical"],
            "high_vulnerabilities": tier_counts["High"],
            "medium_vulnerabilities": tier_counts["Medium"],
            "low_vulnerabilities": tier_counts["Low"],
        },
        "risk_distribution": tier_counts,
        "status_breakdown": status_counts,
        "highest_risk_assets": highest_risk_assets[:5],
        "recent_scans": recent_scans,
        "vulnerability_trends": trends,
    }
