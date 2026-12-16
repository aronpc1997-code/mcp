"""Spike inventario por proyecto: simulado, sin red; verifica solo GET y paginación."""
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "diagnostics"))

import azure_devops as azdo  # noqa: E402
import devops_http  # noqa: E402
import inventory_projects as inv  # noqa: E402
from tests.fakes import FAKE_PAT  # noqa: E402


class FakeOrg:
    def __init__(self):
        self.calls = []

    def __call__(self, method, url, headers, body, timeout, max_bytes):
        self.calls.append(method)
        parts = urlsplit(url)
        path, q = parts.path, {k: v[0] for k, v in parse_qs(parts.query).items()}
        if path.endswith("/_apis/projects"):
            return self.ok([{"id": "p1", "name": "Beta", "state": "wellFormed"},
                            {"id": "p2", "name": "Alfa", "state": "wellFormed"}] if q.get("$skip") == "0" else [])
        if path.endswith("/git/repositories"):
            return self.ok([{"name": "repo-b", "defaultBranch": "refs/heads/main"}, {"name": "repo-a", "isDisabled": True}])
        if path.endswith("/_apis/pipelines"):
            if "Alfa" in path:
                return azdo.HttpResponse(403, {}, b"{}")
            if q.get("continuationToken") == "T2":
                return self.ok([{"name": "p2", "folder": "\\"}])
            return self.ok([{"name": "p1", "folder": "\\"}], {"x-ms-continuationtoken": "T2"})
        if path.endswith("/wiki/wikis"):
            return self.ok([{"name": "W", "type": "projectWiki"}])
        if path.endswith("/teams"):
            return self.ok([{"name": "Equipo"}] if q.get("$skip") == "0" else [])
        return azdo.HttpResponse(404, {}, b"{}")

    @staticmethod
    def ok(values, headers=None):
        return azdo.HttpResponse(200, headers or {}, json.dumps({"value": values}).encode())


class InventoryTests(unittest.TestCase):
    def test_inventory_only_get_paginates_and_isolates_errors(self):
        fake = FakeOrg()
        reader = devops_http.DevOpsReadClient(FAKE_PAT, azdo.PAT_ENV, transport=fake)
        report = inv.inventory(reader)
        self.assertEqual(set(fake.calls), {"GET"})
        names = [p["name"] for p in report["projects"]]
        self.assertEqual(names, ["Alfa", "Beta"])
        beta = report["projects"][1]
        self.assertEqual([r["name"] for r in beta["repositories"]], ["repo-a", "repo-b"])
        self.assertEqual(len(beta["pipelines"]["items"]), 2)
        self.assertIn("error_kind", report["projects"][0]["pipelines"])  # 403 aislado al proyecto/sección
        self.assertEqual(beta["teams"]["items"], ["Equipo"])
        md = inv.to_markdown(report)
        self.assertIn("| Alfa | wellFormed | 2 | error | 1 | 1 |", md)
        self.assertNotIn(FAKE_PAT, json.dumps(report) + md)


if __name__ == "__main__":
    unittest.main()
