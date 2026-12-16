"""Credencial común de Azure DevOps: un solo AZURE_DEVOPS_PAT reutilizado por todos los módulos."""
import os
import unittest
from unittest import mock

import azure_boards as boards
import azure_boards_write as abw
import azure_devops as azdo
import azure_pipelines as ap
import azure_pull_requests as apr
import devops_write as dw
from tests.fakes import FAKE_PAT, RoutedTransport, json_response, raw_response

LEGACY_PAT = "synthetic-legacy-pat-1111111111"


class ResolverTests(unittest.TestCase):
    def test_common_pat_for_every_module(self):
        with mock.patch.dict(os.environ, {azdo.PAT_ENV: FAKE_PAT}, clear=True):
            for module_env in (None, azdo.PAT_ENV) + azdo.LEGACY_PAT_ENVS:
                self.assertEqual(azdo.devops_pat(module_env), FAKE_PAT, module_env)
                self.assertEqual(azdo.devops_pat_source(module_env), azdo.PAT_ENV)

    def test_legacy_variable_kept_for_compatibility(self):
        env = {azdo.PAT_ENV: FAKE_PAT, boards.BOARDS_PAT_ENV: LEGACY_PAT}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(azdo.devops_pat(boards.BOARDS_PAT_ENV), LEGACY_PAT)
            self.assertEqual(azdo.devops_pat_source(boards.BOARDS_PAT_ENV), boards.BOARDS_PAT_ENV)
            self.assertEqual(azdo.devops_pat(ap.PIPELINES_PAT_ENV), FAKE_PAT)  # no afecta a otros módulos
        with mock.patch.dict(os.environ, {boards.BOARDS_PAT_ENV: "   "}, clear=True):
            self.assertEqual(azdo.devops_pat(boards.BOARDS_PAT_ENV), "")  # vacía no cuenta

    def test_no_credential(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(azdo.devops_pat(boards.BOARDS_PAT_ENV), "")
            self.assertIsNone(azdo.devops_pat_source())

    def test_source_never_returns_value(self):
        with mock.patch.dict(os.environ, {azdo.PAT_ENV: FAKE_PAT}, clear=True):
            self.assertNotIn(FAKE_PAT, str(azdo.devops_pat_source()))


class ModuleReuseTests(unittest.TestCase):
    """Cada módulo construye su cliente con el mismo PAT, sin variables propias."""

    def test_all_clients_use_common_pat(self):
        env = {azdo.PAT_ENV: FAKE_PAT}
        with mock.patch.dict(os.environ, env, clear=True):
            clients = [azdo.AzureDevOpsClient.from_environment(), apr.PullRequestsClient.from_environment(),
                       boards.BoardsClient.from_environment(), ap.PipelinesClient.from_environment()]
            self.assertFalse(any("falta" in r for r in abw.write_readiness()["reasons"]))
            self.assertFalse(any("falta" in r for r in dw.write_readiness()["reasons"]))
        headers = {c._auth_header for c in clients}
        self.assertEqual(len(headers), 1)  # misma credencial en todos
        for client in clients:
            self.assertNotIn(FAKE_PAT, repr(client))

    def test_missing_common_pat_is_reported_with_common_name(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            for factory in (azdo.AzureDevOpsClient.from_environment, boards.BoardsClient.from_environment,
                            ap.PipelinesClient.from_environment, apr.PullRequestsClient.from_environment):
                with self.assertRaises(azdo.ConfigurationError) as ctx:
                    factory()
                self.assertIn(azdo.PAT_ENV, str(ctx.exception), factory)
            self.assertIn(f"falta {azdo.PAT_ENV}", abw.write_readiness()["reasons"])
            self.assertIn(f"falta {azdo.PAT_ENV}", dw.write_readiness()["reasons"])

    def test_invalid_pat_format(self):
        with mock.patch.dict(os.environ, {azdo.PAT_ENV: "pat con espacios"}, clear=True):
            for factory in (azdo.AzureDevOpsClient.from_environment, boards.BoardsClient.from_environment,
                            ap.PipelinesClient.from_environment):
                with self.assertRaises(azdo.ConfigurationError):
                    factory()


class PermissionsPerServiceTests(unittest.TestCase):
    """Un mismo PAT puede tener permisos en un servicio y no en otro: cada módulo lo detecta por separado."""

    def test_same_pat_ok_for_repos_but_denied_for_pipelines_and_boards(self):
        repos_routed = RoutedTransport([("GET", "/_apis/git/repositories", json_response({"value": []}))])
        repos = azdo.AzureDevOpsClient(FAKE_PAT, transport=lambda u, h, t, m: repos_routed("GET", u, h, None, t, m))
        self.assertEqual(repos.list_repositories()["repositories"], [])
        pipelines = ap.PipelinesClient(FAKE_PAT, ap.PipelinesPolicy(("TribuFinanciamiento",)),
                                       transport=RoutedTransport([("GET", "/_apis/pipelines", raw_response(b"", 403))]))
        with self.assertRaises(azdo.AuthorizationError) as ctx:
            pipelines.list_pipelines()
        self.assertNotIn("Code: Read", str(ctx.exception))  # el mensaje ya no asume un servicio
        boards_client = boards.BoardsClient(FAKE_PAT, boards.ProjectPolicy(("*",)),
                                            transport=RoutedTransport([("GET", "/_apis/projects", raw_response(b"", 401))]))
        with self.assertRaises(azdo.AuthenticationError):
            boards_client.list_projects()

    def test_reuse_does_not_widen_operations(self):
        # Con el PAT común, las escrituras siguen sujetas a sus políticas y aprobaciones.
        import tempfile
        from tests.test_azure_boards_write import FakeApprover
        client = dw.DevOpsWriteClient({"pipelines": FAKE_PAT, "pull_requests": FAKE_PAT}, dw.DevOpsWritePolicy.load(),
                                      abw.OperationStore(tempfile.gettempdir()), FakeApprover(),
                                      transport=RoutedTransport([]))
        with self.assertRaises(azdo.InvalidParameterError):
            client.run_pipeline(pipeline_id=12, branch="develop")
        self.assertFalse(dw.real_writes_enabled())


if __name__ == "__main__":
    unittest.main()
