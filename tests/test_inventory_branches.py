"""Spike inventario de ramas: simulado, sin red; solo GET, clasificación y salida sin correos."""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "diagnostics"))

import azure_devops as azdo  # noqa: E402
import devops_http  # noqa: E402
import inventory_branches as inv  # noqa: E402
from tests.fakes import FAKE_PAT  # noqa: E402

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def commit(days_ago, author="Dev Uno"):
    date = NOW.replace(day=1).timestamp() - days_ago * 86400
    iso = datetime.fromtimestamp(date, timezone.utc).isoformat().replace("+00:00", "Z")
    return {"author": {"name": author, "email": "dev@example.test", "date": iso}, "committer": {"date": iso}}


class FakeProject:
    def __init__(self):
        self.methods = []

    def __call__(self, method, url, headers, body, timeout, max_bytes):
        self.methods.append(method)
        parts = urlsplit(url)
        path, q = parts.path, {k: v[0] for k, v in parse_qs(parts.query).items()}
        if path.endswith("/git/repositories"):
            return ok([{"id": "r1", "name": "repo-a", "defaultBranch": "refs/heads/main"},
                       {"id": "r2", "name": "repo-off", "isDisabled": True}])
        if path.endswith("/policy/configurations"):
            return ok([{"isEnabled": True, "settings": {"scope": [{"repositoryId": "r1", "refName": "refs/heads/release/",
                                                                   "matchKind": "Prefix"}]}}])
        if path.endswith("/r1/refs"):
            if q.get("continuationToken") == "T2":
                return ok([{"name": "refs/heads/old", "creator": {"displayName": "Dev Dos", "uniqueName": "x@y"}},
                           {"name": "refs/tags/v1"}])
            return ok([{"name": "refs/heads/main", "creator": {"displayName": "Dev Uno"}},
                       {"name": "refs/heads/feature/x", "creator": {"displayName": "Dev Uno"}},
                       {"name": "refs/heads/release/1.0", "creator": {"displayName": "Dev Dos"}},
                       {"name": "refs/heads/feature/done", "creator": {"displayName": "Dev Uno"}, "isLocked": False}],
                      {"x-ms-continuationtoken": "T2"})
        if path.endswith("/r1/stats/branches"):
            return ok([{"name": "main", "aheadCount": 0, "behindCount": 0, "commit": commit(1)},
                       {"name": "feature/x", "aheadCount": 3, "behindCount": 1, "commit": commit(5)},
                       {"name": "release/1.0", "aheadCount": 2, "behindCount": 9, "commit": commit(400)},
                       {"name": "feature/done", "aheadCount": 0, "behindCount": 4, "commit": commit(10)},
                       {"name": "old", "aheadCount": 7, "behindCount": 50, "commit": commit(200, "Dev Dos")}])
        return azdo.HttpResponse(404, {}, b"{}")


def ok(values, headers=None):
    return azdo.HttpResponse(200, headers or {}, json.dumps({"value": values}).encode())


class BranchInventoryTests(unittest.TestCase):
    def test_classification_users_and_outputs(self):
        fake = FakeProject()
        reader = devops_http.DevOpsReadClient(FAKE_PAT, azdo.PAT_ENV, transport=fake)
        report = inv.branch_inventory(reader, "P", 90, now=NOW)
        self.assertEqual(set(fake.methods), {"GET"})
        status = {b["branch"]: b["status"] for b in report["branches"]}
        self.assertEqual(status, {"main": "default", "feature/x": "activa", "release/1.0": "protegida",
                                  "feature/done": "fusionada", "old": "inactiva"})
        self.assertNotIn("v1", status)  # tags excluidos
        self.assertEqual(report["repositories"][1]["skipped"], "deshabilitado")
        users = inv.by_user(report)
        self.assertEqual(users["Dev Uno"]["total"], 3)
        self.assertEqual(users["Dev Dos"]["inactiva"], 1)
        stem = inv.write_outputs(report, Path(tempfile.mkdtemp()))
        text = "".join(Path(f"{stem}{ext}").read_text(encoding="utf-8-sig") for ext in (".json", ".csv", ".md"))
        self.assertNotIn("@", text)  # sin correos
        self.assertNotIn(FAKE_PAT, text)


if __name__ == "__main__":
    unittest.main()
