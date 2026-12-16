import asyncio
import json
import os
import sys
import unittest
from pathlib import Path

from mcp import Client, StdioServerParameters

import azure_boards as boards
import azure_devops as azdo
import server as server_module
from tests.fakes import FAKE_PAT, SHA, FakeTransport, json_response, raw_response

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BASE_TOOLS = {"health_check", "list_repositories", "list_branches", "list_files", "get_commit"}
WRITE_WORDS = ("create", "update", "delete", "push", "write", "commit_", "merge", "upload", "exec", "run")


def payload(result):
    if result.structured_content is not None:
        return result.structured_content
    return json.loads(result.content[0].text)


def run(coro):
    return asyncio.run(coro)


async def list_tool_names(target):
    async with Client(target) as client:
        return {t.name: t for t in (await client.list_tools()).tools}


async def call(target, name, arguments=None):
    async with Client(target) as client:
        return await client.call_tool(name, arguments or {})


def server_with(*responses, enable_read_file=False):
    transport = FakeTransport(*responses)
    client = azdo.AzureDevOpsClient(FAKE_PAT, transport=transport)
    return server_module.build_server(enable_read_file, client_provider=lambda: client), transport


class ToolRegistrationTests(unittest.TestCase):
    def test_default_tools_without_read_file(self):
        tools = run(list_tool_names(server_module.build_server()))
        self.assertEqual(set(tools), BASE_TOOLS)

    def test_read_file_only_when_enabled(self):
        tools = run(list_tool_names(server_module.build_server(enable_read_file=True)))
        self.assertEqual(set(tools), BASE_TOOLS | {"read_file"})

    def test_all_tools_read_only_and_no_write_tools(self):
        tools = run(list_tool_names(server_module.build_server(enable_read_file=True)))
        for name, tool in tools.items():
            self.assertTrue(tool.annotations.read_only_hint, name)
            self.assertFalse(tool.annotations.destructive_hint, name)
            self.assertFalse(any(w in name for w in WRITE_WORDS), name)

    def test_tools_do_not_accept_organization_or_url(self):
        # v0.7: 'project' es opcional en Repos; el cliente impide salir del alcance autorizado.
        tools = run(list_tool_names(server_module.build_server(enable_read_file=True)))
        for name, tool in tools.items():
            props = set(tool.input_schema.get("properties", {}))
            self.assertFalse({"organization", "url", "base_url", "command"} & props, name)

    def test_env_flag(self):
        old = os.environ.get(server_module.READ_FILE_ENV)
        try:
            os.environ[server_module.READ_FILE_ENV] = "true"
            self.assertFalse(server_module.read_file_enabled_from_env())
            os.environ[server_module.READ_FILE_ENV] = "1"
            self.assertTrue(server_module.read_file_enabled_from_env())
        finally:
            if old is None:
                os.environ.pop(server_module.READ_FILE_ENV, None)
            else:
                os.environ[server_module.READ_FILE_ENV] = old


class ToolCallTests(unittest.TestCase):
    def test_health_check_makes_no_http_call(self):
        srv, transport = server_with()
        result = run(call(srv, "health_check"))
        self.assertFalse(result.is_error)
        self.assertEqual(payload(result)["status"], "ok")
        self.assertEqual(payload(result)["mode"], "read_only")
        self.assertEqual(transport.calls, [])

    def test_list_branches_through_mcp(self):
        srv, _ = server_with(json_response({"value": [{"name": "refs/heads/main", "objectId": SHA}]}))
        result = run(call(srv, "list_branches", {"top": 5}))
        self.assertFalse(result.is_error)
        self.assertEqual(payload(result)["branches"][0]["name"], "main")

    def test_errors_are_safe(self):
        srv, _ = server_with(raw_response(b"SENSITIVE-BODY", 401))
        result = run(call(srv, "list_repositories"))
        self.assertTrue(result.is_error)
        text = result.content[0].text
        self.assertIn("[authentication]", text)
        self.assertNotIn(FAKE_PAT, text)
        self.assertNotIn("SENSITIVE-BODY", text)

    def test_disallowed_repository_through_mcp(self):
        srv, transport = server_with()
        result = run(call(srv, "list_files", {"repository": "otro-repo"}))
        self.assertTrue(result.is_error)
        self.assertEqual(transport.calls, [])

    def test_unexpected_exception_is_generic(self):
        def boom():
            raise RuntimeError("detalle interno " + FAKE_PAT)
        srv = server_module.build_server(client_provider=boom)
        result = run(call(srv, "list_repositories"))
        self.assertTrue(result.is_error)
        self.assertNotIn(FAKE_PAT, result.content[0].text)

    def test_read_file_not_callable_when_disabled(self):
        srv, transport = server_with()
        result = run(call(srv, "read_file", {"path": "/README.md"}))
        self.assertTrue(result.is_error)
        self.assertEqual(transport.calls, [])

    def test_read_file_when_enabled(self):
        srv, _ = server_with(json_response({"path": "/README.md", "gitObjectType": "blob", "commitId": SHA}),
                             raw_response(b"# Sintetico\n"), enable_read_file=True)
        result = run(call(srv, "read_file", {"path": "/README.md"}))
        self.assertFalse(result.is_error)
        self.assertEqual(payload(result)["content"], "# Sintetico\n")


BOARDS_TOOLS = {"list_projects", "list_teams", "list_my_work_items", "get_work_item", "list_iterations",
                "list_sprint_work_items", "get_work_item_history"}


class BoardsRegistrationTests(unittest.TestCase):
    def boards_server(self, *routes):
        from tests.fakes import RoutedTransport
        transport = RoutedTransport(list(routes))
        client = boards.BoardsClient(FAKE_PAT, boards.ProjectPolicy(("*",)), transport=transport)
        return server_module.build_server(enable_boards=True, boards_client_provider=lambda: client), transport

    def test_boards_disabled_by_default(self):
        tools = run(list_tool_names(server_module.build_server()))
        self.assertFalse(BOARDS_TOOLS & set(tools))

    def test_boards_tools_registered_read_only(self):
        tools = run(list_tool_names(server_module.build_server(enable_boards=True)))
        self.assertEqual(set(tools), BASE_TOOLS | BOARDS_TOOLS)
        for name, tool in tools.items():
            self.assertTrue(tool.annotations.read_only_hint, name)
            self.assertFalse(tool.annotations.destructive_hint, name)
            self.assertFalse(any(w in name for w in WRITE_WORDS), name)
            props = set(tool.input_schema.get("properties", {}))
            self.assertFalse({"organization", "url", "base_url", "command", "query", "wiql"} & props, name)

    def test_boards_env_flag(self):
        old = os.environ.get(server_module.BOARDS_ENV)
        try:
            os.environ[server_module.BOARDS_ENV] = "yes"
            self.assertFalse(server_module.boards_enabled_from_env())
            os.environ[server_module.BOARDS_ENV] = "1"
            self.assertTrue(server_module.boards_enabled_from_env())
        finally:
            if old is None:
                os.environ.pop(server_module.BOARDS_ENV, None)
            else:
                os.environ[server_module.BOARDS_ENV] = old

    def test_list_projects_through_mcp(self):
        srv, _ = self.boards_server(("GET", "/_apis/projects", json_response(
            {"value": [{"name": "TribuFinanciamiento", "id": "11111111-1111-1111-1111-111111111111"}]})))
        result = run(call(srv, "list_projects"))
        self.assertFalse(result.is_error)
        self.assertEqual(payload(result)["projects"][0]["name"], "TribuFinanciamiento")

    def test_boards_errors_are_safe(self):
        srv, _ = self.boards_server(("GET", "/_apis/projects", raw_response(b"SENSITIVE-BODY", 401)))
        result = run(call(srv, "list_my_work_items"))
        self.assertTrue(result.is_error)
        self.assertIn("[authentication]", result.content[0].text)
        self.assertNotIn("SENSITIVE-BODY", result.content[0].text)
        self.assertNotIn(FAKE_PAT, result.content[0].text)

    def test_repos_tools_unaffected_when_boards_enabled(self):
        transport = FakeTransport(json_response({"value": [{"name": "refs/heads/main", "objectId": SHA}]}))
        repos = azdo.AzureDevOpsClient(FAKE_PAT, transport=transport)
        srv = server_module.build_server(client_provider=lambda: repos, enable_boards=True)
        result = run(call(srv, "list_branches"))
        self.assertFalse(result.is_error)
        self.assertEqual(payload(result)["branches"][0]["name"], "main")


WRITE_TOOLS = {"create_work_item", "update_work_item", "add_work_item_comment", "link_work_items"}


class BoardsWriteRegistrationTests(unittest.TestCase):
    def test_no_write_tools_by_default(self):
        for kwargs in ({}, {"enable_boards": True}, {"enable_read_file": True}):
            tools = run(list_tool_names(server_module.build_server(**kwargs)))
            self.assertFalse(WRITE_TOOLS & set(tools), kwargs)

    def write_client(self, routes=()):
        import shutil
        import tempfile
        import azure_boards_write as abw
        from tests.fakes import RoutedTransport
        from tests.test_azure_boards_write import POLICY, FakeApprover
        state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, state, ignore_errors=True)
        self.transport = RoutedTransport(list(routes))
        self.approver = FakeApprover()
        return abw.BoardsWriteClient(FAKE_PAT, POLICY, abw.OperationStore(state), self.approver,
                                     transport=self.transport, real_writes=True, approval_wait=0)

    def test_write_tools_not_registered_without_requirements(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {}, clear=True):
            srv = server_module.build_server(enable_boards=True, enable_boards_write=True)
            tools = run(list_tool_names(srv))
            health = payload(run(call(srv, "health_check")))
        self.assertEqual(set(tools), BASE_TOOLS | BOARDS_TOOLS)
        self.assertFalse(health["boards_write_enabled"])
        self.assertIn("falta AZURE_DEVOPS_PAT", health["boards_write_unavailable_reasons"])
        self.assertEqual(health["mode"], "read_only")

    def test_write_tools_registered_when_requirements_met(self):
        from unittest import mock
        import azure_boards_write as abw
        env = {abw.WRITE_PAT_ENV: FAKE_PAT, abw.REAL_WRITES_ENV: "1"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(abw.LocalDialogApprover, "available", staticmethod(lambda: (True, "ok"))):
            srv = server_module.build_server(enable_boards=True, enable_boards_write=True)
            tools = run(list_tool_names(srv))
            health = payload(run(call(srv, "health_check")))
        self.assertEqual(set(tools), BASE_TOOLS | BOARDS_TOOLS | WRITE_TOOLS)
        self.assertTrue(health["boards_write_enabled"])
        self.assertTrue(health["real_write_requests_allowed"])
        self.assertEqual(health["write_approval"], "local_windows_dialog")
        self.assertEqual(health["mode"], "read_write_with_local_approval")
        self.assertEqual(health["version"], server_module.VERSION)

    def test_write_tools_registered_independently_and_not_read_only(self):
        client = self.write_client()
        tools = run(list_tool_names(server_module.build_server(enable_boards_write=True,
                                                               boards_write_client_provider=lambda: client)))
        self.assertEqual(set(tools), BASE_TOOLS | WRITE_TOOLS)
        for name in WRITE_TOOLS:
            self.assertFalse(tools[name].annotations.read_only_hint, name)
            props = set(tools[name].input_schema.get("properties", {}))
            self.assertIn("operation_id", props)
            self.assertFalse({"patch", "url", "organization", "bypass_rules", "bypassRules",
                              "suppress_notifications", "approved"} & props, name)
        self.assertTrue(tools["update_work_item"].annotations.destructive_hint)

    def test_env_flag(self):
        old = os.environ.get(server_module.BOARDS_WRITE_ENV)
        try:
            os.environ[server_module.BOARDS_WRITE_ENV] = "true"
            self.assertFalse(server_module.boards_write_enabled_from_env())
            os.environ[server_module.BOARDS_WRITE_ENV] = "1"
            self.assertTrue(server_module.boards_write_enabled_from_env())
        finally:
            if old is None:
                os.environ.pop(server_module.BOARDS_WRITE_ENV, None)
            else:
                os.environ[server_module.BOARDS_WRITE_ENV] = old

    def test_create_flow_through_mcp_returns_real_id_only_after_local_approval(self):
        from tests.test_azure_boards_write import (CASE_CRITERIA, CASE_DESCRIPTION, CASE_TITLE, NEW_ID, PARENT_ID,
                                                   base_routes)
        client = self.write_client(base_routes())
        srv = server_module.build_server(enable_boards_write=True, boards_write_client_provider=lambda: client)
        args = {"project": "TribuFinanciamiento", "title": CASE_TITLE, "parent_id": PARENT_ID,
                "description": CASE_DESCRIPTION, "acceptance_criteria": CASE_CRITERIA}
        prepared = run(call(srv, "create_work_item", args))
        self.assertFalse(prepared.is_error)
        op_id = payload(prepared)["operation_id"]
        self.assertEqual(payload(prepared)["status"], "pending_approval")
        blocked = run(call(srv, "create_work_item", {"operation_id": op_id}))  # el chat "confirma", sin clic
        self.assertTrue(blocked.is_error)
        self.assertIn("[approval_required]", blocked.content[0].text)
        creates = lambda: [c for c in self.transport.calls if c["path"].endswith("/workitems/%24Task")
                           and "validateOnly" not in c["query"]]
        self.assertEqual(creates(), [])
        self.approver.decide(True)  # clic del operador en el diálogo local
        executed = run(call(srv, "create_work_item", {"operation_id": op_id}))
        self.assertFalse(executed.is_error)
        self.assertEqual(payload(executed)["work_item_id"], NEW_ID)
        self.assertTrue(payload(executed)["parent_linked"])
        self.assertEqual(len(creates()), 1)

    def test_health_check_reports_write_state(self):
        client = self.write_client()
        result = run(call(server_module.build_server(enable_boards_write=True,
                                                     boards_write_client_provider=lambda: client), "health_check"))
        data = payload(result)
        self.assertTrue(data["boards_write_enabled"])
        self.assertEqual(data["boards_write_unavailable_reasons"], [])


PIPELINE_TOOLS = {"list_pipelines", "list_pipeline_runs", "get_pipeline_run", "get_pipeline_logs"}
SONAR_TOOLS = {"list_sonar_projects", "get_sonar_quality_gate", "get_sonar_metrics", "list_sonar_issues"}
PR_TOOLS = {"list_pull_requests", "get_pull_request", "get_pull_request_changes", "get_pull_request_threads",
            "get_pull_request_statuses"}
DEVOPS_WRITE_TOOLS = {"run_pipeline", "create_pull_request", "update_pull_request", "add_pull_request_comment",
                      "create_repository"}


class DevOpsRegistrationTests(unittest.TestCase):
    def test_nothing_new_by_default(self):
        tools = set(run(list_tool_names(server_module.build_server())))
        self.assertEqual(tools, BASE_TOOLS)

    def test_each_read_module_registers_independently_and_read_only(self):
        for kwargs, expected in (({"enable_pipelines": True}, PIPELINE_TOOLS), ({"enable_sonar": True}, SONAR_TOOLS),
                                 ({"enable_pull_requests": True}, PR_TOOLS)):
            tools = run(list_tool_names(server_module.build_server(**kwargs)))
            self.assertEqual(set(tools), BASE_TOOLS | expected, kwargs)
            for name in expected:
                self.assertTrue(tools[name].annotations.read_only_hint, name)
                props = set(tools[name].input_schema.get("properties", {}))
                # v0.8: en Sonar, 'organization' solo elige entre organizaciones autorizadas (ver test_sonar).
                forbidden = {"url", "server_url", "project_key", "query"} | (set() if expected is SONAR_TOOLS
                                                                             else {"organization"})
                self.assertFalse(forbidden & props, name)

    def test_devops_write_not_registered_without_requirements(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {}, clear=True):
            srv = server_module.build_server(enable_devops_write=True)
            tools = set(run(list_tool_names(srv)))
            health = payload(run(call(srv, "health_check")))
        self.assertFalse(DEVOPS_WRITE_TOOLS & tools)
        self.assertFalse(health["devops_write_enabled"])
        self.assertFalse(health["devops_real_write_requests_allowed"])
        self.assertTrue(health["devops_write_unavailable_reasons"])

    def test_devops_write_registered_with_client_and_not_read_only(self):
        import azure_boards_write as abw
        import devops_write as dw
        import tempfile
        from tests.fakes import RoutedTransport
        from tests.test_azure_boards_write import FakeApprover
        client = dw.DevOpsWriteClient({"pipelines": FAKE_PAT}, dw.DevOpsWritePolicy.load(),
                                      abw.OperationStore(tempfile.gettempdir()), FakeApprover(),
                                      transport=RoutedTransport([]))
        srv = server_module.build_server(enable_devops_write=True, devops_write_client_provider=lambda: client)
        tools = run(list_tool_names(srv))
        self.assertEqual(set(tools), BASE_TOOLS | DEVOPS_WRITE_TOOLS)
        for name in DEVOPS_WRITE_TOOLS:
            self.assertFalse(tools[name].annotations.read_only_hint, name)
            props = set(tools[name].input_schema.get("properties", {}))
            self.assertIn("operation_id", props)
            self.assertFalse({"variables", "yaml_override", "yamlOverride", "stages_to_skip", "status",
                              "auto_complete", "completion_options", "delete_source_branch", "url"} & props, name)
        self.assertTrue(tools["update_pull_request"].annotations.destructive_hint)
        attempt = run(call(srv, "run_pipeline", {"pipeline_id": 12, "branch": "develop"}))
        self.assertTrue(attempt.is_error)  # la política distribuida no habilita ninguna operación
        self.assertIn("no está habilitada", attempt.content[0].text)

    def test_health_reports_modules(self):
        health = payload(run(call(server_module.build_server(enable_pipelines=True, enable_sonar=True,
                                                             enable_pull_requests=True), "health_check")))
        self.assertTrue(health["pipelines_enabled"] and health["sonar_enabled"] and health["pull_requests_enabled"])
        self.assertEqual(health["version"], server_module.VERSION)
        self.assertFalse(health["devops_write_enabled"])

    def test_boards_and_repos_unchanged_when_all_read_modules_enabled(self):
        tools = set(run(list_tool_names(server_module.build_server(enable_boards=True, enable_pipelines=True,
                                                                   enable_sonar=True, enable_pull_requests=True))))
        self.assertEqual(tools, BASE_TOOLS | BOARDS_TOOLS | PIPELINE_TOOLS | SONAR_TOOLS | PR_TOOLS)


class ReposMultiProjectServerTests(unittest.TestCase):
    def test_repo_tools_accept_optional_project(self):
        tools = run(list_tool_names(server_module.build_server(enable_read_file=True)))
        for name in ("list_repositories", "list_branches", "list_files", "get_commit", "read_file"):
            props = tools[name].input_schema.get("properties", {})
            self.assertIn("project", props, name)
            self.assertNotIn("project", tools[name].input_schema.get("required", []), name)
            self.assertTrue(tools[name].annotations.read_only_hint, name)

    def test_multi_project_mode_registration_and_health(self):
        from unittest import mock
        import azure_devops as azdo_module
        with mock.patch.dict(os.environ, {azdo_module.MULTI_PROJECT_ENV: "1"}, clear=True):
            srv = server_module.build_server(enable_boards=True)
            tools = set(run(list_tool_names(srv)))
            health = payload(run(call(srv, "health_check")))
        self.assertIn("find_work_item_repositories", tools)
        self.assertEqual(health["repos_scope"], "multi_project")
        self.assertIsNone(health["project"])
        self.assertEqual(health["allowed_repositories"], ["*"])
        with mock.patch.dict(os.environ, {}, clear=True):
            srv = server_module.build_server(enable_boards=True)
            self.assertNotIn("find_work_item_repositories", set(run(list_tool_names(srv))))
            self.assertEqual(payload(run(call(srv, "health_check")))["repos_scope"], "single_project")

    def test_list_repositories_through_mcp_multi_project(self):
        from tests.test_repos_multiproject import make as make_repos
        client, _ = make_repos()
        srv = server_module.build_server(client_provider=lambda: client)
        result = run(call(srv, "list_repositories", {"contains": "mtcrd"}))
        self.assertFalse(result.is_error)
        self.assertEqual(payload(result)["repositories"][0]["project"], "ProyectoBeta")
        missing = run(call(srv, "list_branches", {"repository": "core-secreto"}))
        self.assertTrue(missing.is_error)
        self.assertIn("[not_found]", missing.content[0].text)


class StdioServerTests(unittest.TestCase):
    """Arranca server.py como subproceso stdio, igual que tunnel-client. Sin PAT: no hay red."""

    def params(self, extra_env=None):
        env = {"PYTHONIOENCODING": "utf-8"}
        env.update(extra_env or {})
        return StdioServerParameters(command=sys.executable, args=[str(PROJECT_ROOT / "server.py")],
                                     env=env, cwd=str(PROJECT_ROOT))

    def test_stdio_initialize_and_tools(self):
        async def scenario():
            async with Client(self.params()) as client:
                tools = {t.name for t in (await client.list_tools()).tools}
                health = await client.call_tool("health_check", {})
                listing = await client.call_tool("list_repositories", {})
                return tools, health, listing

        tools, health, listing = run(scenario())
        self.assertEqual(tools, BASE_TOOLS)
        self.assertEqual(payload(health)["azure_devops"], "not_configured")
        self.assertFalse(payload(health)["read_file_enabled"])
        self.assertTrue(listing.is_error)
        self.assertIn("[configuration]", listing.content[0].text)

    def test_stdio_read_file_flag(self):
        async def scenario():
            async with Client(self.params({server_module.READ_FILE_ENV: "1"})) as client:
                return {t.name for t in (await client.list_tools()).tools}

        self.assertEqual(run(scenario()), BASE_TOOLS | {"read_file"})

    def test_stdio_boards_flag_without_pat(self):
        async def scenario():
            async with Client(self.params({server_module.BOARDS_ENV: "1"})) as client:
                tools = {t.name for t in (await client.list_tools()).tools}
                listing = await client.call_tool("list_projects", {})
                return tools, listing

        tools, listing = run(scenario())
        self.assertEqual(tools, BASE_TOOLS | BOARDS_TOOLS)
        self.assertTrue(listing.is_error)
        self.assertIn("[configuration]", listing.content[0].text)

    def test_stdio_boards_write_flag_without_pat_registers_nothing(self):
        async def scenario():
            async with Client(self.params({server_module.BOARDS_ENV: "1", server_module.BOARDS_WRITE_ENV: "1"})) as client:
                tools = {t.name for t in (await client.list_tools()).tools}
                health = await client.call_tool("health_check", {})
                return tools, health

        tools, health = run(scenario())
        self.assertEqual(tools, BASE_TOOLS | BOARDS_TOOLS)
        self.assertFalse(payload(health)["boards_write_enabled"])
        self.assertIn("falta AZURE_DEVOPS_PAT", payload(health)["boards_write_unavailable_reasons"])

    def test_stdio_devops_read_modules_without_credentials(self):
        async def scenario():
            env = {server_module.PIPELINES_ENV: "1", server_module.SONAR_ENV: "1",
                   server_module.PULL_REQUESTS_ENV: "1", server_module.DEVOPS_WRITE_ENV: "1"}
            async with Client(self.params(env)) as client:
                tools = {t.name for t in (await client.list_tools()).tools}
                runs = await client.call_tool("list_pipeline_runs", {"repository": "neo-comercial-web-fe"})
                gate = await client.call_tool("get_sonar_quality_gate", {})
                prs = await client.call_tool("list_pull_requests", {})
                return tools, runs, gate, prs

        tools, runs, gate, prs = run(scenario())  # sin credenciales: no hay red
        self.assertEqual(tools, BASE_TOOLS | PIPELINE_TOOLS | SONAR_TOOLS | PR_TOOLS)  # escritura sin requisitos
        for result in (runs, gate, prs):
            self.assertTrue(result.is_error)
            self.assertIn("[configuration]", result.content[0].text)

    def test_stdio_enable_boards_and_write_with_requirements(self):
        import azure_boards_write as abw
        if not abw.LocalDialogApprover.available()[0]:
            self.skipTest("sin escritorio interactivo para el aprobador local")

        async def scenario():
            env = {server_module.BOARDS_ENV: "1", server_module.BOARDS_WRITE_ENV: "1",
                   abw.WRITE_PAT_ENV: FAKE_PAT, abw.REAL_WRITES_ENV: "1"}
            async with Client(self.params(env)) as client:
                tools = {t.name: t for t in (await client.list_tools()).tools}
                health = await client.call_tool("health_check", {})
                return tools, health

        tools, health = run(scenario())  # solo registro: no se invoca ninguna herramienta de escritura
        self.assertEqual(set(tools), BASE_TOOLS | BOARDS_TOOLS | WRITE_TOOLS)
        for name in WRITE_TOOLS:
            self.assertFalse(tools[name].annotations.read_only_hint)
        self.assertTrue(payload(health)["boards_write_enabled"])
        self.assertTrue(payload(health)["real_write_requests_allowed"])


if __name__ == "__main__":
    unittest.main()
