import json
import os
import tempfile
import unittest
from pathlib import Path

import azure_boards as boards
import azure_devops as azdo
from tests.fakes import FAKE_PAT, RoutedTransport, json_response, raw_response

# Datos sintéticos.
P1 = {"name": "TribuFinanciamiento", "id": "11111111-1111-1111-1111-111111111111", "state": "wellFormed",
      "visibility": "private", "description": "no debe devolverse"}
P2 = {"name": "ProyectoBeta", "id": "22222222-2222-2222-2222-222222222222", "state": "wellFormed"}
P3 = {"name": "ProyectoRestringido", "id": "33333333-3333-3333-3333-333333333333", "state": "wellFormed"}
TEAM = {"name": "Equipo Alfa", "id": "44444444-4444-4444-4444-444444444444", "description": "x"}
ITER = "55555555-5555-5555-5555-555555555555"
PERSON = {"displayName": "Persona Sintetica", "uniqueName": "persona@example.test", "id": "abc"}

ALL = boards.ProjectPolicy(allowed=("*",), denied=("ProyectoRestringido",))


def projects_response(*projects):
    return json_response({"count": len(projects), "value": list(projects)})


def item(wid, project="TribuFinanciamiento", **fields):
    base = {"System.Id": wid, "System.TeamProject": project, "System.WorkItemType": "Task",
            "System.Title": f"Tarea {wid}", "System.State": "Active", "System.AssignedTo": PERSON}
    base.update(fields)
    return {"id": wid, "rev": 3, "fields": base}


def batch_from(items):
    by_id = {i["id"]: i for i in items}
    return lambda call: json_response({"value": [by_id[i] for i in call["body"]["ids"] if i in by_id]})


def make(routes, policy=ALL):
    transport = RoutedTransport(routes)
    return boards.BoardsClient(FAKE_PAT, policy, transport=transport), transport


PROJECTS_ROUTE = ("GET", "/_apis/projects", projects_response(P1, P2, P3))


class PolicyTests(unittest.TestCase):
    def test_deny_overrides_allow(self):
        self.assertFalse(ALL.permits("ProyectoRestringido", P3["id"]))
        self.assertTrue(ALL.permits("ProyectoBeta", P2["id"]))

    def test_explicit_allowlist_by_name_or_id(self):
        policy = boards.ProjectPolicy(allowed=("tribufinanciamiento", P2["id"]))
        self.assertTrue(policy.permits("TribuFinanciamiento", P1["id"]))
        self.assertTrue(policy.permits("ProyectoBeta", P2["id"]))
        self.assertFalse(policy.permits("ProyectoRestringido", P3["id"]))

    def test_deny_all(self):
        self.assertFalse(boards.ProjectPolicy(allowed=("*",), denied=("*",)).permits("X", "y"))

    def test_load_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "no-existe.json"
            with self.assertRaises(azdo.ConfigurationError):
                boards.ProjectPolicy.load(missing)
            bad = Path(tmp) / "bad.json"
            for content in ("{", '{"allowed_projects": "*"}', '{"allowed_projects": [""]}', "[]"):
                bad.write_text(content, encoding="utf-8")
                with self.assertRaises(azdo.ConfigurationError, msg=content):
                    boards.ProjectPolicy.load(bad)
            good = Path(tmp) / "good.json"
            good.write_text(json.dumps({"allowed_projects": ["A"], "denied_projects": ["B"]}), encoding="utf-8")
            self.assertEqual(boards.ProjectPolicy.load(good), boards.ProjectPolicy(("A",), ("B",)))

    def test_shipped_policy_is_valid(self):
        self.assertIsInstance(boards.ProjectPolicy.load(), boards.ProjectPolicy)


class AuthAndTransportTests(unittest.TestCase):
    def test_missing_pat(self):
        old = os.environ.pop(boards.BOARDS_PAT_ENV, None)
        try:
            with self.assertRaises(azdo.ConfigurationError):
                boards.BoardsClient.from_environment()
        finally:
            if old is not None:
                os.environ[boards.BOARDS_PAT_ENV] = old

    def test_pat_not_in_repr_and_basic_auth(self):
        client, transport = make([PROJECTS_ROUTE])
        self.assertNotIn(FAKE_PAT, repr(client))
        client.list_projects()
        self.assertTrue(transport.calls[0]["headers"]["Authorization"].startswith("Basic "))
        self.assertEqual(transport.calls[0]["query"]["api-version"], "7.1")
        self.assertTrue(transport.calls[0]["url"].startswith("https://dev.azure.com/bancoguayaquil/_apis/projects"))

    def test_only_get_and_query_posts_allowed(self):
        boards.assert_allowed_method("GET", "https://dev.azure.com/bancoguayaquil/_apis/projects")
        boards.assert_allowed_method("POST", "https://dev.azure.com/bancoguayaquil/_apis/wit/wiql")
        boards.assert_allowed_method("POST", "https://dev.azure.com/bancoguayaquil/_apis/wit/workitemsbatch")
        for method, path in (("POST", "/_apis/wit/workitems/$Task"), ("PATCH", "/_apis/wit/workitems/1"),
                             ("DELETE", "/_apis/wit/workitems/1"), ("PUT", "/_apis/wit/wiql"),
                             ("POST", "/_apis/wit/workItems/1/comments")):
            with self.assertRaises(azdo.ConfigurationError, msg=f"{method} {path}"):
                boards.assert_allowed_method(method, "https://dev.azure.com/bancoguayaquil" + path)

    def test_default_transport_rejects_write_before_network(self):
        with self.assertRaises(azdo.ConfigurationError):
            boards.urllib_boards_transport("PATCH", "https://dev.azure.com/bancoguayaquil/_apis/wit/workitems/1",
                                           {}, b"[]", 1, 10)

    def test_http_errors_are_safe(self):
        cases = [(401, azdo.AuthenticationError), (302, azdo.AuthenticationError), (403, azdo.AuthorizationError),
                 (404, azdo.NotFoundError), (429, azdo.RateLimitError), (503, azdo.UpstreamError),
                 (400, azdo.InvalidParameterError)]
        for status, exc in cases:
            client, _ = make([("GET", "/_apis/projects", raw_response(b"SENSITIVE-BODY", status))])
            with self.assertRaises(exc, msg=status) as ctx:
                client.list_projects()
            self.assertNotIn("SENSITIVE-BODY", str(ctx.exception))
            self.assertNotIn(FAKE_PAT, str(ctx.exception))

    def test_retry_after_on_200_is_reported(self):
        response = projects_response(P1)
        response.headers["retry-after"] = "12"
        client, _ = make([("GET", "/_apis/projects", response)])
        self.assertEqual(client.list_projects()["throttling"], {"retry_after_seconds": 12})

    def test_response_too_large(self):
        big = raw_response(b"x" * (azdo.MAX_RESPONSE_BYTES + 10), 200, "application/json")
        client, _ = make([("GET", "/_apis/projects", big)])
        with self.assertRaises(azdo.ResponseTooLargeError):
            client.list_projects()


class ProjectAccessTests(unittest.TestCase):
    def test_list_projects_applies_policy_and_minimizes(self):
        client, _ = make([PROJECTS_ROUTE])
        result = client.list_projects()
        self.assertEqual([p["name"] for p in result["projects"]], ["ProyectoBeta", "TribuFinanciamiento"])
        self.assertEqual(result["total"], 2)
        self.assertNotIn("description", result["projects"][1])

    def test_projects_pagination_from_api(self):
        page1 = [{"name": f"P{i:03}", "id": f"id-{i}"} for i in range(boards.PROJECT_PAGE)]
        page2 = [{"name": "Z-last", "id": "id-last"}]
        client, transport = make([("GET", "/_apis/projects", [projects_response(*page1), projects_response(*page2)])])
        result = client.list_projects(top=10, skip=95)
        skips = [c["query"]["$skip"] for c in transport.calls_to("/_apis/projects")]
        self.assertEqual(skips, ["0", str(boards.PROJECT_PAGE)])
        self.assertEqual(result["total"], boards.PROJECT_PAGE + 1)
        self.assertEqual(len(result["projects"]), 6)
        self.assertIsNone(result["next_skip"])

    def test_projects_cached(self):
        client, transport = make([PROJECTS_ROUTE, ("GET", "/teams", json_response({"value": [TEAM]}))])
        client.list_projects()
        client.list_teams("TribuFinanciamiento")
        self.assertEqual(len(transport.calls_to("/_apis/projects")), 1)

    def test_denied_and_unknown_projects_same_error_and_no_data_request(self):
        client, transport = make([PROJECTS_ROUTE])
        messages = set()
        for project in ("ProyectoRestringido", P3["id"], "NoExiste"):
            with self.assertRaises(azdo.NotFoundError) as ctx:
                client.list_teams(project)
            messages.add(str(ctx.exception))
        self.assertEqual(len(messages), 1)
        self.assertEqual({c["path"] for c in transport.calls}, {"/bancoguayaquil/_apis/projects"})

    def test_list_teams(self):
        client, transport = make([PROJECTS_ROUTE, ("GET", "/teams", json_response({"value": [TEAM]}))])
        result = client.list_teams("tribufinanciamiento")
        self.assertEqual(result["teams"], [{"name": "Equipo Alfa", "id": TEAM["id"]}])
        self.assertIn(P1["id"], transport.calls_to("/teams")[0]["path"])

    def test_invalid_project_names(self):
        client, transport = make([PROJECTS_ROUTE])
        for value in ("", "a\nb", "x" * 200, 5, None):
            with self.assertRaises(azdo.InvalidParameterError):
                client.list_teams(value)
        self.assertEqual(transport.calls, [])


class MyWorkItemsTests(unittest.TestCase):
    def routes(self, wiql_ids, items):
        return [PROJECTS_ROUTE,
                ("POST", "/_apis/wit/wiql", json_response({"workItems": [{"id": i} for i in wiql_ids]})),
                ("POST", "/_apis/wit/workitemsbatch", batch_from(items))]

    def test_wiql_is_controlled(self):
        client, transport = make(self.routes([1, 2], [item(1), item(2, project="ProyectoBeta")]))
        result = client.list_my_work_items(states=["Active", "En Progreso"], types=["task", "Bug"])
        query = transport.calls_to("/wiql")[0]["body"]["query"]
        self.assertIn("[System.AssignedTo] = @Me", query)
        self.assertIn("[System.TeamProject] IN ('TribuFinanciamiento', 'ProyectoBeta')", query)
        self.assertNotIn("ProyectoRestringido", query)
        self.assertIn("[System.WorkItemType] IN ('Task', 'Bug')", query)
        self.assertIn("[System.State] IN ('Active', 'En Progreso')", query)
        self.assertTrue(query.endswith("ORDER BY [System.Id] ASC"))
        self.assertEqual([i["id"] for i in result["items"]], [1, 2])

    def test_default_excludes_closed_states(self):
        client, transport = make(self.routes([], []))
        client.list_my_work_items()
        self.assertIn("[System.State] NOT IN ('Closed', 'Done', 'Removed')",
                      transport.calls_to("/wiql")[0]["body"]["query"])

    def test_wiql_injection_rejected_without_request(self):
        client, transport = make(self.routes([], []))
        for kwargs in ({"states": ["Active') OR 1=1 --"]}, {"states": ["a'b"]}, {"types": ["Task' OR '1'='1"]},
                       {"types": ["Epic"]}, {"states": ["x"] * 11}, {"top": 0}, {"top": boards.MAX_ITEMS + 1},
                       {"after_id": -5}, {"after_id": "1 OR 1=1"}):
            with self.assertRaises(azdo.InvalidParameterError, msg=kwargs):
                client.list_my_work_items(**kwargs)
        self.assertEqual(transport.calls_to("/wiql"), [])

    def test_keyset_pagination(self):
        items = [item(i) for i in (10, 11, 12)]
        client, transport = make(self.routes([10, 11, 12], items))
        page = client.list_my_work_items(top=2)
        self.assertEqual(transport.calls_to("/wiql")[0]["query"]["$top"], "3")
        self.assertEqual([i["id"] for i in page["items"]], [10, 11])
        self.assertEqual(page["next_after_id"], 11)
        self.assertEqual(transport.calls_to("/workitemsbatch")[0]["body"]["ids"], [10, 11])
        client.list_my_work_items(top=2, after_id=11)
        self.assertIn("[System.Id] > 11", transport.calls_to("/wiql")[-1]["body"]["query"])

    def test_single_project_filter(self):
        client, transport = make(self.routes([], []))
        client.list_my_work_items(project="ProyectoBeta")
        self.assertIn("IN ('ProyectoBeta')", transport.calls_to("/wiql")[0]["body"]["query"])
        with self.assertRaises(azdo.NotFoundError):
            client.list_my_work_items(project="ProyectoRestringido")

    def test_items_from_denied_projects_are_dropped(self):
        client, _ = make(self.routes([1, 2], [item(1), item(2, project="ProyectoRestringido")]))
        self.assertEqual([i["id"] for i in client.list_my_work_items()["items"]], [1])

    def test_personal_data_minimized(self):
        client, _ = make(self.routes([1], [item(1, **{"System.Title": "Cliente 0912345678 correo cliente@example.test"})]))
        result = client.list_my_work_items()
        text = json.dumps(result)
        self.assertNotIn("persona@example.test", text)
        self.assertNotIn("0912345678", text)
        self.assertNotIn("cliente@example.test", text)
        self.assertEqual(result["items"][0]["assigned_to"], "Persona Sintetica")
        self.assertEqual(result["redactions"], 2)

    def test_no_authorized_projects_makes_no_query(self):
        client, transport = make([PROJECTS_ROUTE], policy=boards.ProjectPolicy(allowed=("Otro",)))
        self.assertEqual(client.list_my_work_items()["items"], [])
        self.assertEqual(transport.calls_to("/wiql"), [])


class WorkItemDetailTests(unittest.TestCase):
    def detail(self, project="TribuFinanciamiento"):
        data = item(7, project=project, **{
            "System.Description": "<div>Hola <b>mundo</b></div><ul><li>uno</li></ul><script>x()</script>",
            "Microsoft.VSTS.Common.AcceptanceCriteria": "<p>Dado cédula 0912345678 y tarjeta 4111 1111 1111 1111</p>",
            "Microsoft.VSTS.Common.Priority": 2,
            "System.CreatedBy": PERSON,
        })
        data["relations"] = [
            {"rel": "System.LinkTypes.Hierarchy-Reverse", "url": "https://dev.azure.com/bancoguayaquil/_apis/wit/workItems/3",
             "attributes": {"name": "Parent"}},
            {"rel": "ArtifactLink", "url": "vstfs:///Git/Commit/x"},
            {"rel": "AttachedFile", "url": "https://dev.azure.com/x/_apis/wit/attachments/y"},
        ]
        return data

    def test_get_work_item(self):
        client, transport = make([PROJECTS_ROUTE, ("GET", "/_apis/wit/workitems/7", json_response(self.detail()))])
        result = client.get_work_item(7)
        self.assertEqual(transport.calls_to("/workitems/7")[0]["query"]["$expand"], "relations")
        self.assertEqual(result["description"], "Hola mundo\n\n- uno")
        self.assertNotIn("0912345678", result["acceptance_criteria"])
        self.assertNotIn("4111", result["acceptance_criteria"])
        self.assertEqual(result["relations"], [{"type": "Parent", "work_item_id": 3}])
        self.assertEqual(result["other_links"], {"ArtifactLink": 1, "AttachedFile": 1})
        self.assertEqual(result["priority"], 2)
        self.assertNotIn("persona@example.test", json.dumps(result))
        self.assertNotIn("created_by", result)

    def test_work_item_from_denied_project_not_returned(self):
        client, _ = make([PROJECTS_ROUTE, ("GET", "/_apis/wit/workitems/7",
                                           json_response(self.detail("ProyectoRestringido")))])
        with self.assertRaises(azdo.NotFoundError) as ctx:
            client.get_work_item(7)
        self.assertNotIn("Hola", str(ctx.exception))

    def test_long_text_truncated(self):
        data = item(7, **{"System.Description": "a" * (boards.MAX_TEXT_CHARS + 100)})
        client, _ = make([PROJECTS_ROUTE, ("GET", "/_apis/wit/workitems/7", json_response(data))])
        result = client.get_work_item(7)
        self.assertEqual(len(result["description"]), boards.MAX_TEXT_CHARS)
        self.assertEqual(result["truncated_fields"], ["description"])

    def test_invalid_ids(self):
        client, transport = make([])
        for value in (0, -1, True, "7", 2**31, 1.5):
            with self.assertRaises(azdo.InvalidParameterError):
                client.get_work_item(value)
        self.assertEqual(transport.calls, [])


class IterationTests(unittest.TestCase):
    ITERATIONS = json_response({"count": 3, "value": [
        {"id": ITER, "name": "Sprint 1", "path": "P\\Sprint 1",
         "attributes": {"startDate": "2026-10-01T00:00:00Z", "finishDate": "2026-10-14T00:00:00Z", "timeFrame": "past"}},
        {"id": "66666666-6666-6666-6666-666666666666", "name": "Sprint 2", "path": "P\\Sprint 2",
         "attributes": {"timeFrame": "current"}},
        {"id": "77777777-7777-7777-7777-777777777777", "name": "Sprint 3", "attributes": {"timeFrame": "future"}},
    ]})

    def test_list_iterations_with_team(self):
        client, transport = make([PROJECTS_ROUTE, ("GET", "/teams", json_response({"value": [TEAM]})),
                                  ("GET", "/_apis/work/teamsettings/iterations", self.ITERATIONS)])
        result = client.list_iterations("TribuFinanciamiento", team="Equipo Alfa", timeframe="past")
        call = transport.calls_to("/teamsettings/iterations")[0]
        self.assertTrue(call["path"].startswith(f"/bancoguayaquil/{P1['id']}/{TEAM['id']}/_apis/work/"))
        self.assertNotIn("$timeframe", call["query"])
        self.assertEqual([i["name"] for i in result["iterations"]], ["Sprint 1"])

    def test_current_uses_documented_parameter_and_values_key(self):
        response = json_response({"values": [{"id": ITER, "name": "S", "attributes": {"timeFrame": "current"}}]})
        client, transport = make([PROJECTS_ROUTE, ("GET", "/teamsettings/iterations", response)])
        result = client.list_iterations("TribuFinanciamiento", timeframe="current")
        self.assertEqual(transport.calls_to("/teamsettings/iterations")[0]["query"]["$timeframe"], "current")
        self.assertEqual(len(result["iterations"]), 1)

    def test_unknown_team_and_bad_timeframe(self):
        client, _ = make([PROJECTS_ROUTE, ("GET", "/teams", json_response({"value": [TEAM]}))])
        with self.assertRaises(azdo.NotFoundError):
            client.list_iterations("TribuFinanciamiento", team="Otro equipo")
        with self.assertRaises(azdo.InvalidParameterError):
            client.list_iterations("TribuFinanciamiento", timeframe="all")

    def test_sprint_work_items_pagination(self):
        relations = [{"rel": None, "source": None, "target": {"id": i}} for i in (1, 2, 3)]
        relations.append({"rel": "System.LinkTypes.Hierarchy-Forward", "source": {"id": 1}, "target": {"id": 2}})
        client, transport = make([
            PROJECTS_ROUTE,
            ("GET", f"/iterations/{ITER}/workitems", json_response({"workItemRelations": relations})),
            ("POST", "/_apis/wit/workitemsbatch", batch_from([item(1), item(2), item(3)])),
        ])
        page = client.list_sprint_work_items("TribuFinanciamiento", ITER, top=2)
        self.assertEqual([i["id"] for i in page["items"]], [1, 2])
        self.assertEqual((page["total"], page["next_skip"]), (3, 2))
        page2 = client.list_sprint_work_items("TribuFinanciamiento", ITER, top=2, skip=2)
        self.assertEqual([i["id"] for i in page2["items"]], [3])
        self.assertIsNone(page2["next_skip"])
        self.assertLessEqual(len(transport.calls_to("/workitemsbatch")[0]["body"]["ids"]), boards.MAX_ITEMS)

    def test_bad_iteration_id(self):
        client, transport = make([PROJECTS_ROUTE])
        for value in ("../x", "abc", ITER + "/x", None):
            with self.assertRaises(azdo.InvalidParameterError):
                client.list_sprint_work_items("TribuFinanciamiento", value)
        self.assertEqual(transport.calls_to("/workitems"), [])


class HistoryTests(unittest.TestCase):
    UPDATES = json_response({"count": 2, "value": [
        {"id": 1, "rev": 1, "revisedBy": PERSON, "fields": {
            "System.State": {"newValue": "New"},
            "System.Title": {"newValue": "Titulo con 0912345678"},
            "System.ChangedDate": {"newValue": "2026-10-01T00:00:00Z"},
            "System.Rev": {"newValue": 1}}},
        {"id": 2, "rev": 2, "revisedBy": PERSON, "fields": {
            "System.State": {"oldValue": "New", "newValue": "Active"},
            "System.AssignedTo": {"oldValue": None, "newValue": PERSON},
            "System.Description": {"newValue": "<p>texto con cliente@example.test</p>"}},
         "relations": {"added": [{"rel": "x"}]}},
    ]})

    def test_history_minimized(self):
        client, transport = make([
            PROJECTS_ROUTE,
            ("GET", "/_apis/wit/workitems/9", json_response({"id": 9, "fields": {"System.TeamProject": "ProyectoBeta"}})),
            ("GET", "/_apis/wit/workItems/9/updates", self.UPDATES),
        ])
        result = client.get_work_item_history(9, top=2)
        self.assertEqual(transport.calls_to("/updates")[0]["query"], {"$top": "2", "$skip": "0", "api-version": "7.1"})
        self.assertEqual(transport.calls_to("/workitems/9")[0]["query"]["fields"], "System.TeamProject")
        first, second = result["updates"]
        self.assertEqual(first["changes"], [{"field": "System.State", "old": None, "new": "New"}])
        self.assertEqual(first["other_fields_changed"], ["System.Title"])
        self.assertEqual(first["date"], "2026-10-01T00:00:00Z")
        self.assertIn({"field": "System.AssignedTo", "old": None, "new": "Persona Sintetica"}, second["changes"])
        self.assertEqual(second["relations_added"], 1)
        text = json.dumps(result)
        for leaked in ("0912345678", "cliente@example.test", "persona@example.test"):
            self.assertNotIn(leaked, text)
        self.assertEqual(result["next_skip"], 2)

    def test_history_of_denied_project_not_fetched(self):
        client, transport = make([
            PROJECTS_ROUTE,
            ("GET", "/_apis/wit/workitems/9",
             json_response({"id": 9, "fields": {"System.TeamProject": "ProyectoRestringido"}})),
        ])
        with self.assertRaises(azdo.NotFoundError):
            client.get_work_item_history(9)
        self.assertEqual(transport.calls_to("/updates"), [])

    def test_history_limits(self):
        client, _ = make([])
        with self.assertRaises(azdo.InvalidParameterError):
            client.get_work_item_history(9, top=boards.MAX_HISTORY + 1)


class TextHelpersTests(unittest.TestCase):
    def test_redaction_keeps_dates_and_short_ids(self):
        text = "Fecha 2026-11-03 10:20, HU 12345, versión 1.2.3"
        self.assertEqual(boards.redact_personal_data(text), (text, 0))

    def test_redaction_patterns(self):
        text, count = boards.redact_personal_data("ced 1712345678 ruc 1712345678001 tel +593991234567 "
                                                  "tarjeta 4111-1111-1111-1111 mail a.b@example.test")
        self.assertEqual(count, 5)
        self.assertNotRegex(text, r"\d{6,}")

    def test_display_name_strips_email(self):
        self.assertEqual(boards.display_name("Persona Sintetica <persona@example.test>"), "Persona Sintetica")
        self.assertIsNone(boards.display_name(None))


class ReadOnlyTests(unittest.TestCase):
    def test_client_exposes_only_read_operations(self):
        public = {n for n in dir(boards.BoardsClient) if not n.startswith("_")}
        self.assertEqual(public, {"from_environment", "verify_access", "list_projects", "list_teams",
                                  "list_my_work_items", "get_work_item", "list_iterations",
                                  "list_sprint_work_items", "get_work_item_history"})

    def test_all_posts_are_query_endpoints(self):
        client, transport = make([
            PROJECTS_ROUTE,
            ("POST", "/_apis/wit/wiql", json_response({"workItems": [{"id": 1}]})),
            ("POST", "/_apis/wit/workitemsbatch", batch_from([item(1)])),
        ])
        client.list_my_work_items()
        client.verify_access()
        for call in transport.calls:
            self.assertIn(call["method"], ("GET", "POST"))
            if call["method"] == "POST":
                self.assertTrue(call["path"].endswith(("/_apis/wit/wiql", "/_apis/wit/workitemsbatch")))


if __name__ == "__main__":
    unittest.main()
