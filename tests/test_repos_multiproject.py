import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import azure_boards as boards
import azure_devops as azdo
import repo_links
from tests.fakes import FAKE_PAT, SHA, RoutedTransport, json_response, raw_response

# Datos sintéticos: nombres de repositorios y proyectos de prueba; GUID ficticios.
NEO = {"id": "aaaaaaaa-0000-0000-0000-000000000001", "name": "neo-comercial-web-fe",
       "project": {"id": "11111111-1111-1111-1111-111111111111", "name": "TribuFinanciamiento"},
       "defaultBranch": "refs/heads/develop"}
MTCRD = {"id": "bbbbbbbb-0000-0000-0000-000000000002", "name": "mtcrd-perfil-financiero-api-be",
         "project": {"id": "22222222-2222-2222-2222-222222222222", "name": "ProyectoBeta"},
         "defaultBranch": "refs/heads/main"}
COMUN_A = {"id": "cccccccc-0000-0000-0000-000000000003", "name": "comun",
           "project": {"id": "11111111-1111-1111-1111-111111111111", "name": "TribuFinanciamiento"}}
COMUN_B = {"id": "dddddddd-0000-0000-0000-000000000004", "name": "comun",
           "project": {"id": "22222222-2222-2222-2222-222222222222", "name": "ProyectoBeta"}}
SECRETO = {"id": "eeeeeeee-0000-0000-0000-000000000005", "name": "core-secreto",
           "project": {"id": "33333333-3333-3333-3333-333333333333", "name": "ProyectoRestringido"}}
ARCHIVADO = {"id": "ffffffff-0000-0000-0000-000000000006", "name": "archivado", "isDisabled": True,
             "project": {"id": "22222222-2222-2222-2222-222222222222", "name": "ProyectoBeta"}}
ALL_REPOS = [NEO, MTCRD, COMUN_A, COMUN_B, SECRETO, ARCHIVADO]
POLICY = azdo.ReposPolicy(("*",), ("ProyectoRestringido",), ("*",), ("ProyectoBeta/archivado",))
INDEX_PATH = "/bancoguayaquil/_apis/git/repositories"


def make(extra=(), policy=POLICY, repos=None):
    routed = RoutedTransport(list(extra) + [("GET", INDEX_PATH, json_response({"value": repos or ALL_REPOS}))])
    transport = lambda url, headers, timeout, max_bytes: routed("GET", url, headers, None, timeout, max_bytes)  # noqa: E731
    return azdo.AzureDevOpsClient(FAKE_PAT, transport=transport, policy=policy), routed


class ReposPolicyTests(unittest.TestCase):
    def load(self, data):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "r.json").write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return azdo.ReposPolicy.load(str(tmp / "r.json"))

    def test_fails_closed(self):
        for data in ("{", "[]", {}, {"allowed_projects": ["*"]}, {"allowed_projects": [], "allowed_repositories": ["*"]},
                     {"allowed_projects": ["*"], "allowed_repositories": [""]},
                     {"allowed_projects": ["*"], "allowed_repositories": ["*"], "denied_projects": "x"}):
            with self.assertRaises(azdo.ConfigurationError, msg=data):
                self.load(data)
        self.assertEqual(azdo.ReposPolicy.load().allowed_projects, ("*",))

    def test_deny_precedence_and_qualified_entries(self):
        self.assertFalse(POLICY.permits("ProyectoRestringido", "core-secreto"))
        self.assertFalse(POLICY.permits("ProyectoBeta", "archivado"))
        self.assertTrue(POLICY.permits("ProyectoBeta", "mtcrd-perfil-financiero-api-be"))
        narrow = azdo.ReposPolicy(("TribuFinanciamiento", "ProyectoBeta"), (), ("neo-comercial-web-fe",
                                                                            "ProyectoBeta/mtcrd-perfil-financiero-api-be"))
        self.assertTrue(narrow.permits("TribuFinanciamiento", "neo-comercial-web-fe"))
        self.assertTrue(narrow.permits("ProyectoBeta", "mtcrd-perfil-financiero-api-be"))
        self.assertFalse(narrow.permits("TribuFinanciamiento", "mtcrd-perfil-financiero-api-be"))
        self.assertFalse(narrow.permits("ProyectoBeta", "comun"))


class DiscoveryTests(unittest.TestCase):
    def test_list_all_accessible_repositories_across_projects(self):
        client, transport = make()
        result = client.list_repositories()
        self.assertEqual(transport.calls[0]["path"], INDEX_PATH)  # nivel organización, sin proyecto fijo
        self.assertEqual(result["scope"], "multi_project")
        names = [(r["project"], r["name"]) for r in result["repositories"]]
        self.assertEqual(names, [("ProyectoBeta", "comun"), ("ProyectoBeta", "mtcrd-perfil-financiero-api-be"),
                                 ("TribuFinanciamiento", "comun"), ("TribuFinanciamiento", "neo-comercial-web-fe")])
        self.assertEqual(result["total"], 4)
        self.assertNotIn("core-secreto", str(result))
        self.assertNotIn("archivado", str(result))

    def test_search_filter_and_pagination(self):
        client, transport = make()
        found = client.list_repositories(contains="MTCRD")
        self.assertEqual([r["name"] for r in found["repositories"]], ["mtcrd-perfil-financiero-api-be"])
        page = client.list_repositories(top=3)
        self.assertEqual((len(page["repositories"]), page["next_skip"]), (3, 3))
        last = client.list_repositories(top=3, skip=3)
        self.assertIsNone(last["next_skip"])
        self.assertEqual(len(transport.calls), 1)  # índice en caché
        only_beta = client.list_repositories(project="proyectobeta")
        self.assertEqual({r["project"] for r in only_beta["repositories"]}, {"ProyectoBeta"})
        for bad in ("a/b", "x\n", "%2e%2e"):
            with self.assertRaises(azdo.InvalidParameterError):
                client.list_repositories(contains=bad)

    def test_branches_of_repository_in_other_project(self):
        client, transport = make(extra=[("GET", f"/{MTCRD['id']}/refs", json_response(
            {"value": [{"name": "refs/heads/main", "objectId": SHA}]}))])
        result = client.list_branches("mtcrd-perfil-financiero-api-be")
        self.assertEqual(transport.calls[-1]["path"],
                         f"/bancoguayaquil/ProyectoBeta/_apis/git/repositories/{MTCRD['id']}/refs")
        self.assertEqual((result["repository"], result["project"]), ("mtcrd-perfil-financiero-api-be", "ProyectoBeta"))
        self.assertEqual(result["branches"][0]["name"], "main")

    def test_default_repository_kept_for_compatibility(self):
        client, transport = make(extra=[("GET", f"/{NEO['id']}/refs", json_response({"value": []}))])
        result = client.list_branches()
        self.assertEqual((result["repository"], result["project"]), ("neo-comercial-web-fe", "TribuFinanciamiento"))
        self.assertIn("/bancoguayaquil/TribuFinanciamiento/", transport.calls[-1]["path"])

    def test_ambiguous_name_requires_project(self):
        client, _ = make(extra=[("GET", f"/{COMUN_B['id']}/refs", json_response({"value": []}))])
        with self.assertRaises(azdo.InvalidParameterError) as ctx:
            client.list_branches("comun")
        self.assertIn("ProyectoBeta", str(ctx.exception))
        self.assertEqual(client.list_branches("comun", project="ProyectoBeta")["project"], "ProyectoBeta")
        self.assertEqual(client.list_branches(COMUN_B["id"])["repository"], "comun")  # también por GUID

    def test_unauthorized_or_missing_same_error_without_further_requests(self):
        client, transport = make()
        messages = set()
        for kwargs in ({"repository": "core-secreto"}, {"repository": "archivado"}, {"repository": "no-existe"},
                       {"repository": "neo-comercial-web-fe", "project": "ProyectoRestringido"},
                       {"repository": "neo-comercial-web-fe", "project": "ProyectoBeta"}):
            with self.assertRaises(azdo.NotFoundError, msg=kwargs) as ctx:
                client.list_branches(**kwargs)
            messages.add(str(ctx.exception))
        self.assertEqual(len(messages), 1)
        self.assertEqual({c["path"] for c in transport.calls}, {INDEX_PATH})

    def test_name_validation_before_network(self):
        client, transport = make()
        for repo in ("../neo-comercial-web-fe", "a/b", "x\\y", "a\x00", "..", "x" * 300):
            with self.assertRaises(azdo.InvalidParameterError, msg=repo):
                client.list_branches(repo)
        self.assertEqual(transport.calls, [])

    def test_files_read_and_commit_use_resolved_project(self):
        base = f"/{MTCRD['id']}"
        client, transport = make(extra=[
            ("GET", f"{base}/commits/{SHA}", json_response({"commitId": SHA, "changes": []})),
            ("GET", f"{base}/items", lambda call: json_response({"value": [{"path": "/src", "isFolder": True}]})
             if call["query"].get("scopePath") else (json_response({"path": "/README.md", "gitObjectType": "blob"})
                                                       if call["query"].get("$format") == "json"
                                                       else raw_response(b"# Sintetico\n")))])
        self.assertEqual(client.get_commit(SHA, "mtcrd-perfil-financiero-api-be")["project"], "ProyectoBeta")
        self.assertEqual(client.list_files("mtcrd-perfil-financiero-api-be")["entries"][0]["path"], "/src")
        self.assertEqual(client.read_file("/README.md", "mtcrd-perfil-financiero-api-be")["content"], "# Sintetico\n")
        for call in transport.calls[1:]:
            self.assertTrue(call["path"].startswith("/bancoguayaquil/ProyectoBeta/_apis/git/repositories/"))
        with self.assertRaises(azdo.InvalidParameterError):  # traversal sigue bloqueado
            client.read_file("/src/../../x", "mtcrd-perfil-financiero-api-be")
        with self.assertRaises(azdo.ContentRejectedError):  # archivos sensibles siguen bloqueados
            client.read_file("/.env", "mtcrd-perfil-financiero-api-be")

    def test_pat_without_permissions(self):
        for status, exc in ((401, azdo.AuthenticationError), (403, azdo.AuthorizationError),
                            (203, azdo.AuthenticationError), (500, azdo.UpstreamError)):
            routed = RoutedTransport([("GET", INDEX_PATH, raw_response(b"SENSITIVE", status))])
            client = azdo.AzureDevOpsClient(
                FAKE_PAT, transport=lambda u, h, t, m: routed("GET", u, h, None, t, m), policy=POLICY)
            with self.assertRaises(exc, msg=status) as ctx:
                client.list_repositories()
            self.assertNotIn("SENSITIVE", str(ctx.exception))
            self.assertNotIn(FAKE_PAT, str(ctx.exception))

    def test_verify_access_counts_only(self):
        client, _ = make()
        self.assertEqual(client.verify_access(), {"repositories": 4, "projects": 2})


class ModeSelectionTests(unittest.TestCase):
    def test_environment_selects_mode(self):
        with mock.patch.dict(os.environ, {azdo.PAT_ENV: FAKE_PAT}, clear=True):
            self.assertIsNone(azdo.AzureDevOpsClient.from_environment()._policy)
        with mock.patch.dict(os.environ, {azdo.PAT_ENV: FAKE_PAT, azdo.MULTI_PROJECT_ENV: "1"}, clear=True):
            self.assertIsNotNone(azdo.AzureDevOpsClient.from_environment()._policy)
        with mock.patch.dict(os.environ, {azdo.MULTI_PROJECT_ENV: "true"}, clear=True):
            self.assertFalse(azdo.multi_project_enabled())

    def test_single_project_mode_unchanged(self):
        routed = RoutedTransport([("GET", "/bancoguayaquil/TribuFinanciamiento/_apis/git/repositories",
                                   json_response({"value": ALL_REPOS}))])
        client = azdo.AzureDevOpsClient(FAKE_PAT, transport=lambda u, h, t, m: routed("GET", u, h, None, t, m))
        result = client.list_repositories()
        self.assertEqual(result, {"organization": "bancoguayaquil", "project": "TribuFinanciamiento", "repositories": [
            {"name": "neo-comercial-web-fe", "id": NEO["id"], "default_branch": "develop", "is_disabled": False}]})
        with self.assertRaises(azdo.InvalidParameterError):
            client.list_branches("mtcrd-perfil-financiero-api-be")


class WorkItemRepositoriesTests(unittest.TestCase):
    def link(self, kind, repo, ref):
        return {"rel": "ArtifactLink", "url": f"vstfs:///Git/{kind}/{repo['project']['id']}%2F{repo['id']}%2F{ref}",
                "attributes": {"name": "x"}}

    def test_only_verifiable_links_are_reported(self):
        hu = {"id": 218511, "fields": {"System.TeamProject": "TribuFinanciamiento", "System.WorkItemType": "User Story",
                                       "System.Title": "TRIBU-1676 HU sintética"},
              "relations": [
                  {"rel": "System.LinkTypes.Hierarchy-Forward",
                   "url": "https://dev.azure.com/bancoguayaquil/_apis/wit/workItems/228851"},
                  {"rel": "System.LinkTypes.Hierarchy-Forward",
                   "url": "https://dev.azure.com/bancoguayaquil/_apis/wit/workItems/999"},
                  self.link("PullRequestId", NEO, "88"),
                  {"rel": "ArtifactLink", "url": "vstfs:///Git/Commit/x%2Fno-guid%2Fabc"},  # formato no reconocido
                  self.link("Commit", SECRETO, SHA),  # repositorio denegado: no se revela
                  {"rel": "Hyperlink", "url": "https://example.test"}]}
        children = {"value": [
            {"id": 228851, "fields": {"System.TeamProject": "TribuFinanciamiento"},
             "relations": [self.link("Commit", NEO, SHA), self.link("Ref", MTCRD, "GBfeature/tribu-1676")]},
            {"id": 999, "fields": {"System.TeamProject": "ProyectoNoAutorizado"},
             "relations": [self.link("Commit", COMUN_A, SHA)]}]}
        btransport = RoutedTransport([
            ("GET", "/_apis/projects", json_response({"value": [
                {"name": "TribuFinanciamiento", "id": "11111111-1111-1111-1111-111111111111"}]})),
            ("GET", "/_apis/wit/workitems/218511", json_response(hu)),
            ("POST", "/_apis/wit/workitemsbatch", json_response(children))])
        bclient = boards.BoardsClient(FAKE_PAT, boards.ProjectPolicy(("TribuFinanciamiento",)), transport=btransport)
        rclient, _ = make()
        result = repo_links.find_work_item_repositories(bclient, rclient, 218511)
        batch = btransport.calls_to("/workitemsbatch")[0]["body"]
        self.assertEqual((batch["ids"], batch["$expand"]), ([228851, 999], "relations"))
        repos = {(r["project"], r["repository"]): r for r in result["repositories"]}
        self.assertEqual(set(repos), {("TribuFinanciamiento", "neo-comercial-web-fe"),
                                      ("ProyectoBeta", "mtcrd-perfil-financiero-api-be")})
        neo = repos[("TribuFinanciamiento", "neo-comercial-web-fe")]
        self.assertEqual((neo["pull_requests"], neo["commits"], neo["linked_from_work_items"]),
                         (["88"], [SHA], [218511, 228851]))
        self.assertEqual(repos[("ProyectoBeta", "mtcrd-perfil-financiero-api-be")]["branches"], ["feature/tribu-1676"])
        self.assertEqual(result["unresolved_links"], 2)
        self.assertEqual(result["work_items_scanned"], 2)  # el hijo de un proyecto no autorizado se descarta
        self.assertNotIn("core-secreto", json.dumps(result))
        self.assertNotIn("comun", json.dumps(result))

    def test_parse_artifact(self):
        self.assertEqual(repo_links.parse_artifact(f"vstfs:///Git/Commit/p%2F{NEO['id']}%2F{SHA}"),
                         ("commit", NEO["id"], SHA))
        for bad in (None, "https://x", "vstfs:///Git/Commit/onlyone", "vstfs:///Git/Tag/p%2F" + NEO["id"] + "%2Fv1",
                    "vstfs:///Git/Commit/p%2Fnot-a-guid%2Fabc"):
            self.assertIsNone(repo_links.parse_artifact(bad), bad)


if __name__ == "__main__":
    unittest.main()
