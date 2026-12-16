"""Pruebas de Azure DevOps Wiki con un servidor Wiki simulado en memoria (sin red ni publicaciones reales)."""
import asyncio
import json
import os
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

import azure_boards_write as abw
import azure_devops as azdo
import azure_wiki as wiki
import server as server_module
from azure_devops import HttpResponse
from mcp import Client
from tests.fakes import FAKE_PAT
from tests.test_azure_boards_write import FakeApprover

WIKI_ID = "11111111-2222-3333-4444-555555555555"
CODE_WIKI_ID = "99999999-2222-3333-4444-555555555555"
WIKI_NAME = "Wiki Tribu Financiamiento"
BASE = "/Squad - Data"
POLICY = wiki.WikiPolicy(("TribuFinanciamiento",), (WIKI_NAME, "Code Wiki"), ("/",), (BASE,),
                         ("create_wiki_page", "update_wiki_page"))
DOC = "# Ecosistema Buró\n\n```mermaid\nC4Context\n  System(buro, \"Buró legacy\")\n```\n\n| SP | Uso |\n|---|---|\n| sp_consulta | lectura |\n"


def json_resp(payload, status=200, headers=None):
    return HttpResponse(status, {"content-type": "application/json; charset=utf-8", **(headers or {})},
                        json.dumps(payload).encode("utf-8"))


class FakeWiki:
    """Wiki simulada: páginas con ETag, If-Match y errores inyectables. Registra cada solicitud."""

    def __init__(self, pages=None):
        self.pages = {}
        self.version = 0
        for path, content in (pages or {BASE: "Página del squad", BASE + "/Buro": "v1"}).items():
            self._store(path, content)
        self.calls = []
        self.fail = {}             # (método) -> status a devolver una vez
        self.after_put = None      # callable que altera el estado tras un PUT (concurrencia simulada)

    def _store(self, path, content):
        self.version += 1
        self.pages[path] = (content, f'"etag{self.version:04d}"')

    def __call__(self, method, url, headers, body, timeout, max_bytes):
        parts = urllib.parse.urlsplit(url)
        query = dict(urllib.parse.parse_qsl(parts.query))
        self.calls.append({"method": method, "path": parts.path, "query": query, "headers": dict(headers),
                           "body": json.loads(body) if body else None})
        if method in self.fail:
            return json_resp({"message": "error"}, self.fail.pop(method))
        if parts.path.endswith("/_apis/wiki/wikis"):
            return json_resp({"count": 3, "value": [
                {"id": WIKI_ID, "name": WIKI_NAME, "type": "projectWiki"},
                {"id": CODE_WIKI_ID, "name": "Code Wiki", "type": "codeWiki", "mappedPath": "/docs",
                 "versions": [{"version": "main", "versionType": "branch"}]},
                {"id": "00000000-0000-0000-0000-000000000000", "name": "Otra Wiki", "type": "projectWiki"}]})
        path = query.get("path", "/")
        if method == "GET":
            if path == "/":
                return json_resp({"path": "/", "subPages": self._children("/", query.get("recursionLevel"))})
            if path not in self.pages:
                return json_resp({"message": "WikiPageNotFoundException"}, 404)
            content, etag = self.pages[path]
            page = {"path": path, "id": 7, "isParentPage": bool(self._children(path, "oneLevel")),
                    "subPages": self._children(path, query.get("recursionLevel"))}
            if query.get("includeContent") == "true":
                page["content"] = content
            return json_resp(page, headers={"etag": etag})
        if method == "PUT":
            if_match = headers.get("If-Match")
            if path in self.pages and if_match is None:
                return json_resp({"message": "exists"}, 409)
            if if_match is not None and (path not in self.pages or self.pages[path][1] != if_match):
                return json_resp({"message": "version mismatch"}, 412)
            created = path not in self.pages
            self._store(path, json.loads(body)["content"])
            etag = self.pages[path][1]
            if self.after_put:
                self.after_put(self, path)
            return json_resp({"path": path}, 201 if created else 200, headers={"etag": etag})
        raise AssertionError(f"Método inesperado {method}")

    def _children(self, parent, recursion):
        if recursion not in ("oneLevel", "full"):
            return []
        prefix = "/" if parent == "/" else parent + "/"
        direct = sorted(p for p in self.pages if p.startswith(prefix) and "/" not in p[len(prefix):])
        return [{"path": p, "id": 7, "order": i, "isParentPage": False,
                 "subPages": self._children(p, recursion) if recursion == "full" else []} for i, p in enumerate(direct)]

    def puts(self):
        return [c for c in self.calls if c["method"] == "PUT"]


class WikiTestCase(unittest.TestCase):
    def setUp(self):
        self.state = Path(tempfile.mkdtemp())
        self.fake = FakeWiki()
        self.approver = FakeApprover()

    def make(self, policy=POLICY, writes=True, real=True, transport=None):
        store = abw.OperationStore(self.state)
        return wiki.WikiClient(FAKE_PAT, policy, transport=transport or self.fake, store=store if writes else None,
                               approver=self.approver if writes else None, real_writes=real, approval_wait=0,
                               write_tools_enabled=writes)

    def audit(self):
        f = self.state / "audit.jsonl"
        return [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines()] if f.exists() else []


class ReadTests(WikiTestCase):
    def test_list_wikis_only_authorized_project(self):
        result = self.make(writes=False).list_wikis()
        self.assertEqual([w["name"] for w in result["wikis"]], [WIKI_NAME, "Code Wiki"])
        self.assertEqual(result["not_authorized_names"], ["Otra Wiki"])
        self.assertFalse(result["write_tools_enabled"])
        self.assertTrue(self.fake.calls[0]["path"].startswith("/bancoguayaquil/TribuFinanciamiento/_apis/wiki/wikis"))
        self.assertEqual(self.fake.calls[0]["query"]["api-version"], "7.1")
        self.assertTrue(self.fake.calls[0]["headers"]["Authorization"].startswith("Basic "))

    def test_get_page_returns_content_and_version(self):
        page = self.make(writes=False).get_wiki_page(WIKI_NAME, BASE + "/Buro")
        self.assertEqual(page["content"], "v1")
        self.assertEqual(page["version"], self.fake.pages[BASE + "/Buro"][1])
        self.assertEqual(self.fake.calls[-1]["query"]["includeContent"], "true")
        self.assertTrue(all(c["method"] == "GET" for c in self.fake.calls))

    def test_get_page_by_wiki_id_and_normalized_path(self):
        page = self.make(writes=False).get_wiki_page(WIKI_ID.upper(), "Squad - Data/Buro/")
        self.assertEqual(page["content"], "v1")

    def test_list_pages_recursive(self):
        result = self.make(writes=False).list_wiki_pages(WIKI_NAME, "/", recursive=True)
        self.assertEqual([p["path"] for p in result["pages"]], [BASE, BASE + "/Buro"])
        self.assertEqual(self.fake.calls[-1]["query"]["recursionLevel"], "full")

    def test_missing_page(self):
        with self.assertRaises(azdo.NotFoundError):
            self.make(writes=False).get_wiki_page(WIKI_NAME, BASE + "/NoExiste")

    def test_unauthorized_project(self):
        with self.assertRaises(azdo.NotFoundError):
            self.make(writes=False).list_wikis("OtroProyecto")
        self.assertEqual(self.fake.calls, [])

    def test_unauthorized_wiki(self):
        for name in ("Otra Wiki", "00000000-0000-0000-0000-000000000000", "Inexistente"):
            with self.assertRaises(azdo.NotFoundError, msg=name):
                self.make(writes=False).get_wiki_page(name, BASE)

    def test_read_path_restriction(self):
        policy = wiki.WikiPolicy(("TribuFinanciamiento",), (WIKI_NAME,), (BASE,))
        client = self.make(policy, writes=False)
        with self.assertRaises(azdo.NotFoundError):
            client.get_wiki_page(WIKI_NAME, "/Otra seccion")
        with self.assertRaises(azdo.NotFoundError):
            client.get_wiki_page(WIKI_NAME, "/Squad - Database")  # prefijo de texto, no de carpeta

    def test_invalid_paths(self):
        client = self.make(writes=False)
        for bad in ("/a/../b", "/a//b", "/a\\b", "/a?x", "/a#b", "/a%2e", "/a\nb", "/", ""):
            with self.assertRaises(azdo.InvalidParameterError, msg=repr(bad)):
                client.get_wiki_page(WIKI_NAME, bad)

    def test_read_redacts_secrets(self):
        self.fake._store(BASE + "/Secreto", "password = SuperSecreta123 y [CLIENTE]")
        page = self.make(writes=False).get_wiki_page(WIKI_NAME, BASE + "/Secreto")
        self.assertNotIn("SuperSecreta123", page["content"])
        self.assertGreater(page["redactions"], 0)

    def test_http_errors(self):
        cases = {401: azdo.AuthenticationError, 403: azdo.AuthorizationError, 404: azdo.NotFoundError,
                 429: azdo.RateLimitError, 500: azdo.UpstreamError, 418: azdo.UpstreamError}
        for status, exc in cases.items():
            self.fake.fail["GET"] = status
            with self.assertRaises(exc, msg=status):
                self.make(writes=False).list_wikis()

    def test_login_page_is_authentication_error(self):
        transport = lambda *a: HttpResponse(200, {"content-type": "text/html"}, b"<html>login</html>")  # noqa: E731
        with self.assertRaises(azdo.AuthenticationError):
            self.make(writes=False, transport=transport).list_wikis()

    def test_pat_not_in_repr_or_errors(self):
        client = self.make(writes=False)
        self.assertNotIn(FAKE_PAT, repr(client))
        self.fake.fail["GET"] = 401
        with self.assertRaises(azdo.AuthenticationError) as ctx:
            client.list_wikis()
        self.assertNotIn(FAKE_PAT, str(ctx.exception))


class PreviewTests(WikiTestCase):
    def test_preview_create_has_no_side_effects(self):
        result = self.make().preview_wiki_change(WIKI_NAME, BASE + "/Buro/C4", DOC)
        self.assertEqual(result["operation"], "create_wiki_page")
        self.assertTrue(result["can_publish"], result["blockers"])
        self.assertEqual(self.fake.puts(), [])
        self.assertEqual(self.approver.requests, [])

    def test_preview_update_diff_and_stale_version(self):
        result = self.make().preview_wiki_change(WIKI_NAME, BASE + "/Buro", "v2", expected_version='"old"')
        self.assertEqual(result["operation"], "update_wiki_page")
        self.assertEqual((result["lines_added"], result["lines_removed"]), (1, 1))
        self.assertIn("la versión cambió desde la lectura (ETag distinto); relea la página", result["blockers"])

    def test_preview_reports_policy_and_secret_blockers(self):
        result = self.make().preview_wiki_change(WIKI_NAME, "/Otra/Pagina", "token = abcdefghijklmnop")
        self.assertFalse(result["can_publish"])
        self.assertTrue(any("secretos" in b for b in result["blockers"]))
        self.assertTrue(any("rutas de escritura" in b for b in result["blockers"]))


class WriteTests(WikiTestCase):
    def test_create_requires_approval_then_publishes_and_verifies(self):
        client = self.make()
        prepared = client.create_wiki_page(WIKI_NAME, BASE + "/Buro/C4", DOC, comment="Diagrama C4 Buró")
        self.assertEqual(prepared["status"], "pending_approval")
        self.assertEqual(self.fake.puts(), [])
        with self.assertRaises(abw.ApprovalRequiredError):  # sin decisión del operador
            client.create_wiki_page(operation_id=prepared["operation_id"])
        self.assertEqual(self.fake.puts(), [])
        self.approver.decide(True)
        result = client.create_wiki_page(operation_id=prepared["operation_id"])
        self.assertEqual(result["status"], "executed")
        self.assertTrue(result["verified"])
        put = self.fake.puts()[0]
        self.assertNotIn("If-Match", put["headers"])
        self.assertEqual(put["query"], {"path": BASE + "/Buro/C4", "comment": "Diagrama C4 Buró", "api-version": "7.1"})
        self.assertEqual(put["body"], {"content": DOC})
        self.assertEqual(self.fake.pages[BASE + "/Buro/C4"][0], DOC)
        self.assertEqual([e["event"] for e in self.audit()], ["prepared", "approved", "executed"])
        self.assertNotIn("Buró legacy", (self.state / "audit.jsonl").read_text(encoding="utf-8"))
        replay = client.create_wiki_page(operation_id=prepared["operation_id"])
        self.assertTrue(replay["replayed"])
        self.assertEqual(len(self.fake.puts()), 1)

    def test_rejected_by_operator(self):
        client = self.make()
        prepared = client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        self.approver.decide(False)
        with self.assertRaises(abw.ApprovalRequiredError):
            client.create_wiki_page(operation_id=prepared["operation_id"])
        self.assertEqual(self.fake.puts(), [])

    def test_chat_cannot_alter_approved_operation(self):
        client = self.make()
        prepared = client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        self.approver.decide(True)
        with self.assertRaises(azdo.InvalidParameterError):
            client.create_wiki_page(content="otro", operation_id=prepared["operation_id"])
        self.assertEqual(self.fake.puts(), [])

    def test_write_disabled(self):
        with self.assertRaises(abw.WriteDisabledError):
            self.make(writes=False).create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        client = self.make(real=False)
        prepared = client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        self.approver.decide(True)
        with self.assertRaises(abw.WriteDisabledError):
            client.create_wiki_page(operation_id=prepared["operation_id"])
        self.assertEqual(self.fake.puts(), [])

    def test_default_transport_blocks_put_without_real_writes_flag(self):
        with mock.patch.dict(os.environ, {wiki.REAL_WRITES_ENV: ""}):
            with self.assertRaises(abw.WriteDisabledError):
                wiki.wiki_transport("PUT", f"https://dev.azure.com/bancoguayaquil/P/_apis/wiki/wikis/{WIKI_ID}/pages"
                                           "?path=%2Fa&api-version=7.1", {}, b"{}", 5, 100)

    def test_transport_route_allowlist(self):
        base = "https://dev.azure.com/bancoguayaquil/P/_apis/wiki/wikis/W"
        for method, url in (("DELETE", base + "/pages?path=%2Fa"), ("PATCH", base + "/pages?path=%2Fa"),
                            ("POST", base + "/pagesbatch"), ("PUT", base + "/pages"),
                            ("PUT", base + "/pages?path=%2Fa&versionDescriptor.version=main"),
                            ("PUT", "https://dev.azure.com/bancoguayaquil/P/_apis/git/repositories/r/pushes?x=1"),
                            ("PUT", "https://evil.example/bancoguayaquil/P/_apis/wiki/wikis/W/pages?path=%2Fa"),
                            ("GET", "https://dev.azure.com/bancoguayaquil/P/_apis/git/repositories")):
            with self.assertRaises(azdo.ConfigurationError, msg=f"{method} {url}"):
                wiki.assert_allowed_wiki_request(method, url)
        wiki.assert_allowed_wiki_request("PUT", base + "/pages?path=%2Fa&comment=x&api-version=7.1")

    def test_path_outside_write_scope(self):
        client = self.make()
        for path in ("/Otra/Pagina", "/Squad - Database/X", "/"):
            with self.assertRaises(azdo.InvalidParameterError, msg=path):
                client.create_wiki_page(WIKI_NAME, path, DOC)
        self.assertEqual(self.approver.requests, [])

    def test_operation_not_allowed_by_policy(self):
        policy = wiki.WikiPolicy(("TribuFinanciamiento",), (WIKI_NAME,), ("/",), (BASE,), ("create_wiki_page",))
        version = self.fake.pages[BASE + "/Buro"][1]
        with self.assertRaises(azdo.InvalidParameterError):
            self.make(policy).update_wiki_page(WIKI_NAME, BASE + "/Buro", "v2", version)

    def test_code_wiki_write_pinned_to_published_branch(self):
        client = self.make()
        page = client.get_wiki_page("Code Wiki", BASE + "/Buro")
        self.assertEqual((page["wiki_type"], page["branch"]), ("codeWiki", "main"))
        prepared = client.update_wiki_page("Code Wiki", BASE + "/Buro", DOC, page["version"])
        self.assertIn("commit directo en la rama main", self.approver.requests[0].display["summary"])
        self.approver.decide(True)
        result = client.update_wiki_page(operation_id=prepared["operation_id"])
        self.assertTrue(result["verified"])
        put = self.fake.puts()[0]
        self.assertEqual((put["query"]["versionDescriptor.version"], put["query"]["versionDescriptor.versionType"]),
                         ("main", "branch"))
        self.assertEqual(put["headers"]["If-Match"], page["version"])
        for call in self.fake.calls:
            if call["path"].endswith(f"{CODE_WIKI_ID}/pages"):
                self.assertEqual(call["query"].get("versionDescriptor.version"), "main", call)

    def test_project_wiki_requests_have_no_branch(self):
        client = self.make()
        client.get_wiki_page(WIKI_NAME, BASE + "/Buro")
        self.assertNotIn("versionDescriptor.version", self.fake.calls[-1]["query"])

    def test_code_wiki_requires_explicit_rule(self):
        policy = wiki.WikiPolicy(("TribuFinanciamiento",), ("*",), ("/",), write_rules=(
            {"wiki": wiki.PROJECT_WIKI_RULE, "paths": (BASE,), "operations": ("create_wiki_page",)},))
        client = self.make(policy)
        with self.assertRaises(azdo.InvalidParameterError):
            client.create_wiki_page("Code Wiki", BASE + "/X", DOC)
        result = client.create_wiki_page(WIKI_NAME, BASE + "/X", DOC)  # @projectWiki resuelve por tipo
        self.assertEqual(result["status"], "pending_approval")

    def test_code_wiki_without_branch_not_writable(self):
        client = self.make()
        client._project_wikis("TribuFinanciamiento")
        client._wikis["tribufinanciamiento"][1][1]["branch"] = None
        with self.assertRaises(azdo.InvalidParameterError):
            client.create_wiki_page("Code Wiki", BASE + "/X", DOC)

    def test_put_version_descriptor_allowlist(self):
        base = "https://dev.azure.com/bancoguayaquil/P/_apis/wiki/wikis/W/pages?path=%2Fa"
        wiki.assert_allowed_wiki_request("PUT", base + "&versionDescriptor.version=main&versionDescriptor.versionType=branch")
        for bad in ("&versionDescriptor.version=main", "&versionDescriptor.version=x&versionDescriptor.versionType=commit",
                    "&versionDescriptor.version=x&versionDescriptor.versionType=branch&versionDescriptor.versionOptions=none"):
            with self.assertRaises(azdo.ConfigurationError, msg=bad):
                wiki.assert_allowed_wiki_request("PUT", base + bad)

    def test_sensitive_content_blocked(self):
        client = self.make()
        for content in ("password = SuperSecreta123", "Cliente 0912345678 consulta", "correo usuario.prueba@ejemplo.com",
                        "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
                        "<script>alert(1)</script>", "texto [REDACTADO] devuelto por la lectura"):
            with self.assertRaises(wiki.ContentBlockedError, msg=content):
                client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", content)
        with self.assertRaises(wiki.ContentBlockedError):
            client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC, comment="token=abcdefghijklmnop")
        self.assertEqual(self.approver.requests, [])
        self.assertEqual(self.fake.puts(), [])

    def test_content_limits(self):
        client = self.make()
        for content in ("", "   ", "x" * (wiki.MAX_CONTENT_BYTES + 1), "a\x00b", None):
            with self.assertRaises(azdo.InvalidParameterError):
                client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", content)

    def test_create_existing_page_rejected(self):
        with self.assertRaises(abw.DuplicateError):
            self.make().create_wiki_page(WIKI_NAME, BASE + "/Buro", DOC)

    def test_create_requires_existing_parent(self):
        with self.assertRaises(azdo.NotFoundError):
            self.make().create_wiki_page(WIKI_NAME, BASE + "/NoExiste/Hija", DOC)

    def test_update_with_etag(self):
        client = self.make()
        page = client.get_wiki_page(WIKI_NAME, BASE + "/Buro")
        prepared = client.update_wiki_page(WIKI_NAME, BASE + "/Buro", "v2\n", page["version"])
        self.approver.decide(True)
        result = client.update_wiki_page(operation_id=prepared["operation_id"])
        self.assertTrue(result["verified"])
        self.assertEqual(self.fake.puts()[0]["headers"]["If-Match"], page["version"])
        self.assertEqual(result["version"], self.fake.pages[BASE + "/Buro"][1])

    def test_update_requires_version_and_rejects_stale(self):
        client = self.make()
        with self.assertRaises(azdo.InvalidParameterError):
            client.update_wiki_page(WIKI_NAME, BASE + "/Buro", "v2")
        with self.assertRaises(abw.ConflictError):
            client.update_wiki_page(WIKI_NAME, BASE + "/Buro", "v2", '"etag-viejo"')
        with self.assertRaises(azdo.NotFoundError):
            client.update_wiki_page(WIKI_NAME, BASE + "/NoExiste", "v2", '"x"')

    def test_update_identical_content_rejected(self):
        client = self.make()
        version = client.get_wiki_page(WIKI_NAME, BASE + "/Buro")["version"]
        with self.assertRaises(azdo.InvalidParameterError):
            client.update_wiki_page(WIKI_NAME, BASE + "/Buro", "v1", version)

    def test_etag_conflict_while_waiting_for_approval(self):
        client = self.make()
        version = client.get_wiki_page(WIKI_NAME, BASE + "/Buro")["version"]
        prepared = client.update_wiki_page(WIKI_NAME, BASE + "/Buro", "v2", version)
        self.fake._store(BASE + "/Buro", "editada por otra persona")
        self.approver.decide(True)
        with self.assertRaises(abw.ConflictError):
            client.update_wiki_page(operation_id=prepared["operation_id"])
        self.assertEqual(self.fake.puts(), [])
        self.assertEqual(self.fake.pages[BASE + "/Buro"][0], "editada por otra persona")
        self.assertEqual(self.audit()[-1]["event"], "failed")

    def test_server_side_412_is_conflict(self):
        client = self.make()
        version = client.get_wiki_page(WIKI_NAME, BASE + "/Buro")["version"]
        prepared = client.update_wiki_page(WIKI_NAME, BASE + "/Buro", "v2", version)
        self.approver.decide(True)
        self.fake.fail["PUT"] = 412
        with self.assertRaises(abw.ConflictError):
            client.update_wiki_page(operation_id=prepared["operation_id"])

    def test_page_created_concurrently_is_conflict(self):
        client = self.make()
        prepared = client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        self.fake._store(BASE + "/Nueva", "otra persona")
        self.approver.decide(True)
        with self.assertRaises(abw.ConflictError):
            client.create_wiki_page(operation_id=prepared["operation_id"])
        self.assertEqual(self.fake.puts(), [])

    def test_put_http_errors(self):
        for status, exc in ((401, azdo.AuthenticationError), (403, azdo.AuthorizationError),
                            (400, azdo.InvalidParameterError), (500, azdo.UpstreamError)):
            self.fake = FakeWiki()
            self.approver = FakeApprover()
            client = self.make()
            prepared = client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
            self.approver.decide(True)
            self.fake.fail["PUT"] = status
            with self.assertRaises(exc, msg=status):
                client.create_wiki_page(operation_id=prepared["operation_id"])
            self.assertNotIn(BASE + "/Nueva", self.fake.pages)

    def test_verification_detects_mismatch(self):
        client = self.make()
        prepared = client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        self.approver.decide(True)
        self.fake.after_put = lambda fake, path: fake.pages.__setitem__(path, ("contenido alterado", fake.pages[path][1]))
        result = client.create_wiki_page(operation_id=prepared["operation_id"])
        self.assertEqual(result["status"], "executed_unverified")
        self.assertFalse(result["verified"])
        self.assertEqual(self.audit()[-1]["event"], "executed_unverified")

    def test_policy_change_after_prepare_is_enforced(self):
        client = self.make()
        prepared = client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        client._policy = wiki.WikiPolicy(("TribuFinanciamiento",), (WIKI_NAME,), ("/",), ("/Otra",),
                                         ("create_wiki_page",))
        self.approver.decide(True)
        with self.assertRaises(azdo.InvalidParameterError):
            client.create_wiki_page(operation_id=prepared["operation_id"])
        self.assertEqual(self.fake.puts(), [])

    def test_no_delete_or_admin_methods(self):
        for name in ("delete_wiki_page", "move_wiki_page", "rename_wiki_page", "set_wiki_permissions", "create_wiki"):
            self.assertFalse(hasattr(wiki.WikiClient, name), name)


class PolicyTests(unittest.TestCase):
    def load(self, data):
        path = Path(tempfile.mkdtemp()) / "wiki_policy.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return wiki.WikiPolicy.load(path)

    def test_shipped_policy_writes_only_squad_data(self):
        policy = wiki.WikiPolicy.load()
        project_wiki = {"id": WIKI_ID, "name": "cualquier nombre", "type": "projectWiki"}
        code_wiki = {"id": CODE_WIKI_ID, "name": "Code Wiki", "type": "codeWiki"}
        self.assertEqual(policy.projects, ("TribuFinanciamiento",))
        self.assertEqual(policy.wikis, ("*",))  # lectura: todas las wikis del proyecto autorizado
        self.assertTrue(policy.permits_wiki(code_wiki))
        policy.require_write("create_wiki_page", BASE + "/Buro/C4", project_wiki)
        policy.require_write("update_wiki_page", BASE, project_wiki)
        for outside in ("/", "/Otra", "/Squad - Database/X"):
            with self.assertRaises(azdo.InvalidParameterError, msg=outside):
                policy.require_write("update_wiki_page", outside, project_wiki)
        with self.assertRaises(azdo.InvalidParameterError):  # sin regla explícita no se escribe en codeWiki
            policy.require_write("update_wiki_page", BASE + "/X", code_wiki)

    def test_invalid_policies_fail_closed(self):
        base = {"projects": ["TribuFinanciamiento"], "wikis": [WIKI_NAME]}
        for bad in ({}, {**base, "projects": []}, {**base, "wikis": ["Wiki*"]}, {**base, "projects": ["*"]},
                    {**base, "write_rules": [{"wiki": "*", "paths": ["/a"], "operations": ["create_wiki_page"]}]},
                    {**base, "write_rules": [{"wiki": "W", "paths": [], "operations": ["create_wiki_page"]}]},
                    {**base, "write_rules": [{"wiki": "W", "paths": ["/"], "operations": ["create_wiki_page"]}]},
                    {**base, "write_rules": [{"paths": ["/a"], "operations": ["create_wiki_page"]}]},
                    {**base, "write_rules": {"wiki": "W"}},
                    {**base, "write_paths": ["/"]}, {**base, "write_paths": ["/a/../b"]},
                    {**base, "read_paths": ["/A"], "write_paths": ["/B"]},
                    {**base, "allowed_write_operations": ["delete_wiki_page"]}, {**base, "read_paths": []}, []):
            with self.assertRaises(azdo.ConfigurationError, msg=bad):
                self.load(bad)
        with self.assertRaises(azdo.ConfigurationError):
            wiki.WikiPolicy.load(Path(tempfile.mkdtemp()) / "no-existe.json")

    def test_readiness_requires_write_paths(self):
        closed = Path(tempfile.mkdtemp()) / "wiki_policy.json"
        closed.write_text(json.dumps({"projects": ["TribuFinanciamiento"], "wikis": [WIKI_NAME]}), encoding="utf-8")
        with mock.patch.dict(os.environ, {azdo.PAT_ENV: FAKE_PAT}), mock.patch.object(wiki, "POLICY_FILE", closed):
            readiness = wiki.write_readiness(approver_cls=type("A", (), {"available": staticmethod(lambda: (True, "ok"))}))
        self.assertFalse(readiness["ready"])
        self.assertIn("wiki_policy.json no autoriza rutas ni operaciones de escritura", readiness["reasons"])


class ServerTests(unittest.TestCase):
    def tools(self, srv):
        async def go():
            async with Client(srv) as c:
                return {t.name: t for t in (await c.list_tools()).tools}
        return asyncio.run(go())

    def test_wiki_disabled_by_default(self):
        names = set(self.tools(server_module.build_server()))
        self.assertFalse(names & {"list_wikis", "get_wiki_page", "create_wiki_page", "update_wiki_page"})

    def test_read_only_registration(self):
        client = wiki.WikiClient(FAKE_PAT, POLICY, transport=FakeWiki())
        tools = self.tools(server_module.build_server(enable_wiki=True, wiki_client_provider=lambda: client))
        self.assertTrue({"list_wikis", "list_wiki_pages", "get_wiki_page", "preview_wiki_change"} <= set(tools))
        self.assertFalse({"create_wiki_page", "update_wiki_page"} & set(tools))
        for name in ("list_wikis", "list_wiki_pages", "get_wiki_page", "preview_wiki_change"):
            self.assertTrue(tools[name].annotations.read_only_hint, name)

    def test_write_tools_need_readiness(self):
        with mock.patch.dict(os.environ, {azdo.PAT_ENV: ""}):
            tools = self.tools(server_module.build_server(enable_wiki=True, enable_wiki_write=True))
        self.assertNotIn("create_wiki_page", tools)

    def test_write_registration_and_end_to_end(self):
        fake, approver = FakeWiki(), FakeApprover()
        client = wiki.WikiClient(FAKE_PAT, POLICY, transport=fake, store=abw.OperationStore(tempfile.mkdtemp()),
                                 approver=approver, real_writes=True, approval_wait=0, write_tools_enabled=True)
        srv = server_module.build_server(enable_wiki_write=True, wiki_client_provider=lambda: client)

        async def go():
            async with Client(srv) as c:
                tools = {t.name: t for t in (await c.list_tools()).tools}
                page = await c.call_tool("get_wiki_page", {"wiki": WIKI_NAME, "path": BASE + "/Buro"})
                version = json.loads(page.content[0].text)["version"]
                prep = await c.call_tool("update_wiki_page", {"wiki": WIKI_NAME, "path": BASE + "/Buro",
                                                              "content": DOC, "expected_version": version})
                op_id = json.loads(prep.content[0].text)["operation_id"]
                approver.decide(True)
                done = await c.call_tool("update_wiki_page", {"operation_id": op_id})
                health = await c.call_tool("health_check", {})
                return tools, page, done, json.loads(health.content[0].text)

        tools, page, done, health = asyncio.run(go())
        self.assertTrue(tools["update_wiki_page"].annotations.destructive_hint)
        self.assertFalse(tools["create_wiki_page"].annotations.read_only_hint)
        self.assertFalse(page.is_error)
        self.assertEqual(json.loads(done.content[0].text)["status"], "executed")
        self.assertEqual(fake.pages[BASE + "/Buro"][0], DOC)
        self.assertTrue(health["wiki_write_enabled"])


if __name__ == "__main__":
    unittest.main()
