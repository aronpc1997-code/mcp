"""Spike codeWiki: autorización de escritura en la Code Wiki de Créditos Comerciales (simulada, sin red)."""
import json
import tempfile
import unittest
from pathlib import Path

import azure_boards_write as abw
import azure_devops as azdo
import azure_wiki as wiki
from tests.test_azure_wiki import DOC, FakeWiki, WikiTestCase, json_resp

PROPOSED = Path(__file__).resolve().parent.parent / "wiki_policy.codewiki.proposed.json"
PROJECT_WIKI_ID = "11111111-aaaa-bbbb-cccc-000000000001"
CODE_WIKI_ID = "1a501eb9-69c0-4a33-b565-27eac80edd9e"  # ID real (metadato, no secreto) usado por la regla
CODE_WIKI = "Wiki Tribu Financiamiento"
PROJECT_WIKI = "TribuFinanciamiento.wiki"
ROOT = "/arquitectura/squad creditos comerciales/notificaciones reajuste de tasas"
DEV, PROD = ROOT + "/dev", ROOT + "/prod"
SQUAD = "/Squad - Data"


def previous_policy():
    """Política previa a la activación (solo @projectWiki -> /Squad - Data)."""
    return wiki.WikiPolicy(("TribuFinanciamiento",), ("*",), ("/",), write_rules=(
        {"wiki": wiki.PROJECT_WIKI_RULE, "paths": (SQUAD,), "operations": ("create_wiki_page", "update_wiki_page")},))


class SpikeWiki(FakeWiki):
    """Proyecto con una projectWiki y la codeWiki publicada en la rama indicada."""

    def __init__(self, branch="main"):
        super().__init__({"/arquitectura": "a", "/arquitectura/squad creditos comerciales": "s",
                          ROOT: "índice", DEV: "doc dev", SQUAD: "squad"})
        self.branch = branch

    def __call__(self, method, url, headers, body, timeout, max_bytes):
        if method == "GET" and url.split("?")[0].endswith("/_apis/wiki/wikis"):
            self.calls.append({"method": method, "path": url, "query": {}, "headers": dict(headers), "body": None})
            return json_resp({"count": 2, "value": [
                {"id": PROJECT_WIKI_ID, "name": PROJECT_WIKI, "type": "projectWiki"},
                {"id": CODE_WIKI_ID, "name": CODE_WIKI, "type": "codeWiki", "mappedPath": "/",
                 "versions": [{"version": self.branch, "versionType": "branch"}]}]})
        return super().__call__(method, url, headers, body, timeout, max_bytes)


class SpikeCase(WikiTestCase):
    def setUp(self):
        super().setUp()
        self.fake = SpikeWiki()
        self.policy = wiki.WikiPolicy.load(PROPOSED)

    def make(self, policy=None, **kwargs):
        return super().make(policy or self.policy, **kwargs)


class CodeWikiAuthorizationTests(SpikeCase):
    def test_current_policy_explains_empty_write_scope(self):
        # Causa: la única regla vigente es @projectWiki; una codeWiki no coincide → write_scope [].
        current = previous_policy()
        code = {"id": CODE_WIKI_ID, "name": CODE_WIKI, "type": "codeWiki", "branch": "main"}
        self.assertEqual(current.write_scope(code), [])
        self.assertEqual(current.write_scope({"id": PROJECT_WIKI_ID, "name": PROJECT_WIKI, "type": "projectWiki"}),
                         [{"paths": [SQUAD], "operations": ["create_wiki_page", "update_wiki_page"]}])

    def test_write_scope_and_resolution_by_id(self):
        listed = {w["name"]: w for w in self.make(writes=False).list_wikis()["wikis"]}
        self.assertEqual(listed[CODE_WIKI]["write_scope"],
                         [{"paths": [ROOT], "operations": ["create_wiki_page", "update_wiki_page"], "branch": "main"}])
        self.assertEqual(listed[PROJECT_WIKI]["write_scope"],
                         [{"paths": [SQUAD], "operations": ["create_wiki_page", "update_wiki_page"]}])
        page = self.make(writes=False).get_wiki_page(CODE_WIKI_ID, DEV)  # resolución por ID
        self.assertEqual((page["wiki"], page["wiki_type"], page["branch"]), (CODE_WIKI, "codeWiki", "main"))

    def test_create_inside_scope_requires_local_approval(self):
        client = self.make()
        prepared = client.create_wiki_page(CODE_WIKI, PROD, DOC)
        self.assertEqual(prepared["status"], "pending_approval")
        self.assertIn("commit directo en la rama main", self.approver.requests[0].display["summary"])
        self.assertEqual(self.fake.puts(), [])  # nada sale antes de aprobar
        with self.assertRaises(abw.ApprovalRequiredError):
            client.create_wiki_page(operation_id=prepared["operation_id"])
        self.assertEqual(self.fake.puts(), [])
        self.approver.decide(True)
        result = client.create_wiki_page(operation_id=prepared["operation_id"])
        self.assertTrue(result["verified"])
        put = self.fake.puts()[0]
        self.assertEqual(put["query"]["versionDescriptor.version"], "main")
        self.assertNotIn("If-Match", put["headers"])

    def test_update_inside_scope_uses_etag(self):
        client = self.make()
        page = client.get_wiki_page(CODE_WIKI, ROOT)
        prepared = client.update_wiki_page(CODE_WIKI, ROOT, DOC, page["version"])
        self.approver.decide(True)
        client.update_wiki_page(operation_id=prepared["operation_id"])
        self.assertEqual(self.fake.puts()[0]["headers"]["If-Match"], page["version"])

    def test_etag_conflict(self):
        client = self.make()
        page = client.get_wiki_page(CODE_WIKI, ROOT)
        self.fake._store(ROOT, "cambio concurrente")
        with self.assertRaises(abw.ConflictError):
            client.update_wiki_page(CODE_WIKI, ROOT, DOC, page["version"])
        self.assertEqual(self.fake.puts(), [])

    def test_rejected_outside_scope(self):
        client = self.make()
        for outside in ("/arquitectura/squad creditos comerciales/otra", "/arquitectura",
                        ROOT + " v2/prod", ROOT + "-x", SQUAD + "/X"):
            with self.assertRaises(azdo.InvalidParameterError, msg=outside):
                client.create_wiki_page(CODE_WIKI, outside, DOC)
        self.assertEqual(self.approver.requests, [])

    def test_case_variants_rejected_on_code_wiki(self):
        client = self.make()
        for variant in ("/Arquitectura/squad creditos comerciales/notificaciones reajuste de tasas/prod",
                        "/arquitectura/Squad Creditos Comerciales/notificaciones reajuste de tasas/prod",
                        ROOT.upper() + "/prod"):
            with self.assertRaises(azdo.InvalidParameterError, msg=variant):
                client.create_wiki_page(CODE_WIKI, variant, DOC)

    def test_traversal_separators_and_encoding_rejected(self):
        client = self.make()
        for bad in (ROOT + "/../otra", ROOT + "/./prod", ROOT + "//prod", ROOT + "\\..\\otra",
                    ROOT + "/%2e%2e/otra", ROOT + "%2Fprod", ROOT + "/ prod", ROOT + "/prod /x",
                    ROOT + "/pr\x00od", ROOT + "/prod?x=1", ROOT + "/prod#x"):
            with self.assertRaises(azdo.InvalidParameterError, msg=repr(bad)):
                client.create_wiki_page(CODE_WIKI, bad, DOC)
        self.assertEqual(self.approver.requests, [])
        # Espacios externos se recortan: queda la misma ruta autorizada, no una distinta.
        self.assertEqual(wiki.normalize_path("  " + PROD + "/ "), PROD)

    def test_no_delete(self):
        self.assertFalse(hasattr(wiki.WikiClient, "delete_wiki_page"))
        with self.assertRaises(azdo.ConfigurationError):
            wiki.assert_allowed_wiki_request(
                "DELETE", f"https://dev.azure.com/bancoguayaquil/P/_apis/wiki/wikis/{CODE_WIKI_ID}/pages?path=%2Fa")
        with self.assertRaises(azdo.ConfigurationError):
            self.load_policy(operations=["delete_wiki_page"])

    def test_project_wiki_permissions_unchanged(self):
        client = self.make()
        self.assertEqual(client.create_wiki_page(PROJECT_WIKI, SQUAD + "/Nueva", DOC)["status"], "pending_approval")
        with self.assertRaises(azdo.InvalidParameterError):  # la regla de codeWiki no se extiende a projectWiki
            client.create_wiki_page(PROJECT_WIKI, PROD, DOC)
        with self.assertRaises(azdo.InvalidParameterError):  # ni la de projectWiki a la codeWiki
            client.create_wiki_page(CODE_WIKI, SQUAD + "/Nueva", DOC)

    def test_rule_by_id_ignores_renamed_wiki_name(self):
        renamed = {"id": CODE_WIKI_ID, "name": "Otro nombre", "type": "codeWiki", "branch": "main"}
        self.policy.require_write("create_wiki_page", PROD, renamed)
        impostor = {"id": "33333333-0000-0000-0000-000000000000", "name": CODE_WIKI, "type": "codeWiki",
                    "branch": "main"}
        with self.assertRaises(azdo.InvalidParameterError):  # mismo nombre, otro ID: no autorizado
            self.policy.require_write("create_wiki_page", PROD, impostor)

    def test_rule_pinned_to_branch(self):
        self.fake = SpikeWiki(branch="develop")
        client = self.make()
        listed = {w["name"]: w for w in client.list_wikis()["wikis"]}
        self.assertEqual(listed[CODE_WIKI]["write_scope"], [])
        with self.assertRaises(azdo.InvalidParameterError):
            client.create_wiki_page(CODE_WIKI, PROD, DOC)

    def test_execute_rechecks_branch_rule(self):
        client = self.make()
        prepared = client.create_wiki_page(CODE_WIKI, PROD, DOC)
        self.approver.decide(True)
        client._policy = previous_policy()  # política revertida entre preparar y ejecutar
        with self.assertRaises(azdo.InvalidParameterError):
            client.create_wiki_page(operation_id=prepared["operation_id"])
        self.assertEqual(self.fake.puts(), [])

    def test_preview_prod_page(self):
        result = self.make(writes=False).preview_wiki_change(CODE_WIKI, PROD, DOC)
        self.assertEqual((result["operation"], result["branch"], result["blockers"]),
                         ("create_wiki_page", "main", []))
        self.assertFalse(result["can_publish"])  # sin herramientas de escritura: solo vista previa
        self.assertEqual(self.fake.puts(), [])

    # -- configuración

    def load_policy(self, **rule):
        data = json.loads(PROPOSED.read_text(encoding="utf-8"))
        data["write_rules"][1].update(rule)
        path = Path(tempfile.mkdtemp()) / "wiki_policy.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return wiki.WikiPolicy.load(path)

    def test_misconfiguration_fails_closed(self):
        for bad in ({"branch": "*"}, {"branch": ""}, {"branch": 5}, {"branch": "../main"}, {"wiki": "*"},
                    {"paths": ["/"]}, {"paths": [ROOT + "/../x"]}, {"operations": []}):
            with self.assertRaises(azdo.ConfigurationError, msg=bad):
                self.load_policy(**bad)
        data = json.loads(PROPOSED.read_text(encoding="utf-8"))
        data["write_rules"][0]["branch"] = "main"  # rama en regla @projectWiki: inválido
        path = Path(tempfile.mkdtemp()) / "wiki_policy.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(azdo.ConfigurationError):
            wiki.WikiPolicy.load(path)

    def test_proposed_policy_is_minimal(self):
        rules = self.policy.write_rules
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[0], {"wiki": "@projectWiki", "paths": (SQUAD,),
                                    "operations": ("create_wiki_page", "update_wiki_page")})
        self.assertEqual(rules[1], {"wiki": CODE_WIKI_ID, "branch": "main", "paths": (ROOT,),
                                    "operations": ("create_wiki_page", "update_wiki_page")})


if __name__ == "__main__":
    unittest.main()
