from copy import deepcopy
from typing import Any, Dict, List
import re


class FakeCursor:
    def __init__(self, docs: List[Dict[str, Any]]):
        self._docs = docs

    def sort(self, key: str, direction: int = 1):
        self._docs.sort(key=lambda d: d.get(key) or "", reverse=(direction == -1))
        return self

    def limit(self, n: int):
        self._docs = self._docs[:n]
        return self

    async def to_list(self, length: int = 500):
        return deepcopy(self._docs[:length])


class FakeCollection:
    def __init__(self):
        self.docs: List[Dict[str, Any]] = []

    def _matches(self, doc: Dict[str, Any], query: Dict[str, Any]) -> bool:
        for k, v in query.items():
            if k == "$or":
                if not any(self._matches(doc, sub) for sub in v):
                    return False
            elif isinstance(v, dict):
                val = doc.get(k)
                if "$in" in v:
                    if val not in v["$in"]:
                        return False
                if "$regex" in v:
                    flags = re.IGNORECASE if "i" in v.get("$options", "") else 0
                    if not re.search(v["$regex"], str(val or ""), flags):
                        return False
            else:
                if doc.get(k) != v:
                    return False
        return True

    async def find_one(self, query: Dict[str, Any], projection=None):
        for d in self.docs:
            if self._matches(d, query):
                res = deepcopy(d)
                if projection:
                    for pk, pv in projection.items():
                        if pv == 0 and pk in res:
                            res.pop(pk, None)
                return res
        return None

    def find(self, query: Dict[str, Any], projection=None):
        matched = []
        for d in self.docs:
            if self._matches(d, query):
                res = deepcopy(d)
                if projection:
                    for pk, pv in projection.items():
                        if pv == 0 and pk in res:
                            res.pop(pk, None)
                matched.append(res)
        return FakeCursor(matched)

    async def insert_one(self, doc: Dict[str, Any]):
        self.docs.append(deepcopy(doc))

    async def insert_many(self, docs: List[Dict[str, Any]]):
        for d in docs:
            self.docs.append(deepcopy(d))

    async def update_one(self, query: Dict[str, Any], update: Dict[str, Any]):
        class Res:
            matched_count = 0

        res = Res()
        for d in self.docs:
            if self._matches(d, query):
                res.matched_count = 1
                if "$set" in update:
                    d.update(deepcopy(update["$set"]))
                if "$push" in update:
                    for pk, pv in update["$push"].items():
                        d.setdefault(pk, []).append(deepcopy(pv))
                break
        return res

    async def delete_one(self, query: Dict[str, Any]):
        class Res:
            deleted_count = 0

        res = Res()
        for idx, d in enumerate(self.docs):
            if self._matches(d, query):
                self.docs.pop(idx)
                res.deleted_count = 1
                break
        return res

    async def delete_many(self, query: Dict[str, Any]):
        before = len(self.docs)
        self.docs = [d for d in self.docs if not self._matches(d, query)]
        class Res:
            deleted_count = before - len(self.docs)
        return Res()

    async def count_documents(self, query: Dict[str, Any]):
        return sum(1 for d in self.docs if self._matches(d, query))

    def aggregate(self, pipeline: List[Dict[str, Any]]):
        # Supports basic $match + $group for asset open vulnerability stats
        rows = deepcopy(self.docs)
        for stage in pipeline:
            if "$match" in stage:
                rows = [r for r in rows if self._matches(r, stage["$match"])]
            elif "$group" in stage:
                grp = {}
                key_field = stage["$group"]["_id"].lstrip("$")
                for r in rows:
                    kv = r.get(key_field)
                    bucket = grp.setdefault(kv, {"_id": kv, "open_count": 0, "max_risk": 0.0})
                    bucket["open_count"] += 1
                    bucket["max_risk"] = max(bucket["max_risk"], float(r.get("risk_score", 0.0)))
                rows = list(grp.values())
        return FakeCursor(rows)


class FakeDatabase:
    def __init__(self):
        self.organizations = FakeCollection()
        self.users = FakeCollection()
        self.assets = FakeCollection()
        self.scans = FakeCollection()
        self.vulnerabilities = FakeCollection()
        self.reports = FakeCollection()
