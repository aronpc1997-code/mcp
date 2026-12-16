import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import azure_boards_write as abw
import azure_devops as azdo
import devops_write as dw
from tests.fakes import FAKE_PAT, RoutedTransport, json_response, raw_response
from tests.test_azure_boards_write import Clock, FakeApprover

REPO = "neo-comercial-web-fe"
PR_BASE = f"/_apis/git/repositories/{REPO}/pullRequests/88"
POLICY = dw.DevOpsWritePolicy(
    operations=dw.OPERATIONS, projects=("TribuFinanciamiento",), repositories=(REPO,),
    pipelines={12: {"project": "TribuFinanciamiento", "name": "neo-web-fe-ci", "environment": "dev",
                    "allowed_branches": ("develop", "feature/*"), "template_parameters": {"runTests": [True, False]}},
               13: {"project": "TribuFinanciamiento", "name": "neo-web-fe-deploy", "environment": "produccion",
                    "allowed_branches": ("main",), "template_parameters": {}}},
    source_patterns=("feature/*", "bugfix/*"), target_branches=("develop",),
    blocked_environments=dw.DEFAULT_BLOCKED_ENVIRONMENTS,
    repository_creation={"projects": ("TribuFinanciamiento",), "allowed_names": ("tfn-nuevo-api", "tfn-prod-api"),
                         "required_prefix": "tfn-", "allowed_default_branches": ("main", "develop")})
NEW_REPO = "tfn-nuevo-api"
REPO_ID = "0f1e2d3c-0000-4000-8000-000000000001"


def pr(**overrides):
    data = {"pullRequestId": 88, "status": "active", "targetRefName": "refs/heads/develop",
            "sourceRefName": "refs/heads/feature/x", "title": "t"}
    data.update(overrides)
    return data


def routes(extra=()):
    return list(extra) + [
        ("GET", "/_apis/pipelines/12", json_response({"id": 12, "name": "neo-web-fe-ci"})),
        ("GET", "/_apis/pipelines/13", json_response({"id": 13, "name": "neo-web-fe-deploy"})),
        ("POST", "/_apis/pipelines/12/runs", json_response({"id": 777, "state": "inProgress"})),
        ("GET", f"/_apis/git/repositories/{REPO}/refs",
         lambda call: json_response({"value": [{"name": "refs/" + call["query"]["filter"]}]})),
        ("GET", f"/_apis/git/repositories/{REPO}/pullrequests", json_response({"value": []})),
        ("POST", f"/_apis/git/repositories/{REPO}/pullrequests",
         json_response({"pullRequestId": 99, "status": "active", "isDraft": True})),
        ("GET", PR_BASE, json_response(pr())),
        ("PATCH", f"/_apis/git/repositories/{REPO}/pullrequests/88", json_response({"pullRequestId": 88, "title": "n"})),
        ("POST", f"{PR_BASE}/threads", json_response({"id": 5})),
        ("GET", "/_apis/projects/TribuFinanciamiento", json_response({"id": "proj-guid-1", "name": "TribuFinanciamiento"})),
        ("GET", f"/_apis/git/repositories/{NEW_REPO}", raw_response(b"", 404)),
        ("POST", "/TribuFinanciamiento/_apis/git/repositories",
         json_response({"id": REPO_ID, "name": NEW_REPO,
                        "remoteUrl": f"https://bancoguayaquil@dev.azure.com/bancoguayaquil/TribuFinanciamiento/_git/{NEW_REPO}"})),
        ("PATCH", f"/_apis/git/repositories/{REPO_ID}", json_response({"id": REPO_ID, "defaultBranch": "refs/heads/main"})),
    ]


class WriteCase(unittest.TestCase):
    def make(self, extra=(), real=False, policy=POLICY, credentials=None):
        self.state = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.state, ignore_errors=True)
        self.clock = Clock()
        self.store = abw.OperationStore(self.state, self.clock)
        self.approver = FakeApprover()
        self.transport = RoutedTransport(routes(extra))
        creds = credentials or {"pipelines": FAKE_PAT, "pull_requests": FAKE_PAT, "repositories": FAKE_PAT}
        return dw.DevOpsWriteClient(creds, policy, self.store, self.approver, transport=self.transport,
                                    real_writes=real, clock=self.clock, approval_wait=0)

    def writes(self):
        return [c for c in self.transport.calls if c["method"] != "GET"]


class RunPipelineTests(WriteCase):
    def test_prepare_body_is_minimal_and_no_request(self):
        client = self.make()
        result = client.run_pipeline(pipeline_id=12, branch="feature/abc", template_parameters={"runTests": True})
        self.assertEqual(result["request"]["body"], {
            "resources": {"repositories": {"self": {"refName": "refs/heads/feature/abc"}}},
            "templateParameters": {"runTests": True}})
        for key in ("variables", "yamlOverride", "stagesToSkip", "previewRun"):
            self.assertNotIn(key, result["request"]["body"])
        self.assertEqual(self.writes(), [])
        self.assertEqual(len(self.approver.requests), 1)

    def test_policy_rejections(self):
        client = self.make()
        cases = [({"pipeline_id": 99, "branch": "develop"}, azdo.NotFoundError),
                 ({"pipeline_id": 12, "branch": "main"}, azdo.InvalidParameterError),
                 ({"pipeline_id": 12, "branch": "develop", "template_parameters": {"env": "prod"}}, azdo.InvalidParameterError),
                 ({"pipeline_id": 12, "branch": "develop", "template_parameters": {"runTests": "yes"}}, azdo.InvalidParameterError),
                 ({"pipeline_id": 13, "branch": "main"}, azdo.InvalidParameterError),  # ambiente productivo
                 ({"project": "OtroProyecto", "pipeline_id": 12, "branch": "develop"}, azdo.NotFoundError)]
        for kwargs, exc in cases:
            with self.assertRaises(exc, msg=kwargs):
                client.run_pipeline(**kwargs)
        self.assertEqual(self.approver.requests, [])

    def test_pipeline_name_mismatch(self):
        client = self.make(extra=[("GET", "/_apis/pipelines/12", json_response({"id": 12, "name": "otro"}))])
        with self.assertRaises(abw.ConflictError):
            client.run_pipeline(pipeline_id=12, branch="develop")

    def test_execution_requires_approval_and_real_flag(self):
        client = self.make(real=False)
        prepared = client.run_pipeline(pipeline_id=12, branch="develop")
        with self.assertRaises(abw.ApprovalRequiredError):
            client.run_pipeline(operation_id=prepared["operation_id"])
        self.approver.decide(True)
        with self.assertRaises(abw.WriteDisabledError):
            client.run_pipeline(operation_id=prepared["operation_id"])
        self.assertEqual(self.writes(), [])

    def test_execution_with_mocks(self):
        client = self.make(real=True)
        prepared = client.run_pipeline(pipeline_id=12, branch="develop")
        self.approver.decide(True)
        result = client.run_pipeline(operation_id=prepared["operation_id"])
        self.assertEqual((result["run_id"], result["state"]), (777, "inProgress"))
        self.assertIn("_build/results?buildId=777", result["web_url"])
        self.assertEqual(len(self.writes()), 1)
        self.assertTrue(client.run_pipeline(operation_id=prepared["operation_id"])["replayed"])
        self.assertEqual(len(self.writes()), 1)


class ApprovalIsolationTests(WriteCase):
    def test_approval_cannot_be_reused_for_another_operation(self):
        client = self.make(real=True)
        run = client.run_pipeline(pipeline_id=12, branch="develop")
        comment = client.add_pull_request_comment(88, "Comentario sintético")
        # Aprobación con el hash de otra operación: se ignora.
        self.store.record_decision(comment["operation_id"], run["payload_sha256"], True)
        with self.assertRaises(abw.ApprovalRequiredError):
            client.add_pull_request_comment(operation_id=comment["operation_id"])
        # Un operation_id solo sirve para su herramienta.
        with self.assertRaises(azdo.InvalidParameterError):
            client.create_pull_request(operation_id=run["operation_id"])
        self.store.record_decision(run["operation_id"], run["payload_sha256"], True)
        client.run_pipeline(operation_id=run["operation_id"])
        with self.assertRaises(abw.ApprovalRequiredError):
            client.add_pull_request_comment(operation_id=comment["operation_id"])
        self.assertEqual([c["path"].rsplit("/", 1)[-1] for c in self.writes()], ["runs"])

    def test_extra_arguments_on_execute_rejected(self):
        client = self.make()
        prepared = client.run_pipeline(pipeline_id=12, branch="develop")
        with self.assertRaises(azdo.InvalidParameterError):
            client.run_pipeline(pipeline_id=12, operation_id=prepared["operation_id"])

    def test_operator_rejection(self):
        client = self.make(real=True)
        prepared = client.run_pipeline(pipeline_id=12, branch="develop")
        self.approver.decide(False)
        with self.assertRaises(abw.ApprovalRequiredError):
            client.run_pipeline(operation_id=prepared["operation_id"])
        self.assertEqual(self.writes(), [])


class PullRequestWriteTests(WriteCase):
    def test_create_pull_request(self):
        client = self.make(real=True)
        prepared = client.create_pull_request(REPO, "feature/abc", "develop", "Título <b>", "Detalle & más")
        body = prepared["request"]["body"]
        self.assertEqual(body, {"sourceRefName": "refs/heads/feature/abc", "targetRefName": "refs/heads/develop",
                                "title": "Título &lt;b&gt;", "description": "Detalle &amp; más", "isDraft": True})
        self.approver.decide(True)
        result = client.create_pull_request(operation_id=prepared["operation_id"])
        self.assertEqual(result["pull_request_id"], 99)
        self.assertIn("/_git/neo-comercial-web-fe/pullrequest/99", result["web_url"])

    def test_create_policy_rejections(self):
        client = self.make()
        cases = [((REPO, "main", "develop", "t"), azdo.InvalidParameterError),
                 ((REPO, "feature/a", "main", "t"), azdo.InvalidParameterError),
                 ((REPO, "feature/a", "develop", "hola @<1234-abcd>"), azdo.InvalidParameterError),
                 (("otro-repo", "feature/a", "develop", "t"), azdo.InvalidParameterError),
                 ((REPO, "feature/a", "develop", ""), azdo.InvalidParameterError)]
        for args, exc in cases:
            with self.assertRaises(exc, msg=args):
                client.create_pull_request(*args)

    def test_duplicate_and_missing_branch(self):
        client = self.make(extra=[("GET", f"/_apis/git/repositories/{REPO}/pullrequests",
                                   json_response({"value": [{"pullRequestId": 70}]}))])
        with self.assertRaises(abw.DuplicateError):
            client.create_pull_request(REPO, "feature/abc", "develop", "t")
        client = self.make(extra=[("GET", f"/_apis/git/repositories/{REPO}/refs", json_response({"value": []}))])
        with self.assertRaises(azdo.NotFoundError):
            client.create_pull_request(REPO, "feature/abc", "develop", "t")

    def test_update_only_title_description(self):
        client = self.make()
        prepared = client.update_pull_request(88, REPO, title="Nuevo")
        self.assertEqual(prepared["request"]["body"], {"title": "Nuevo"})
        with self.assertRaises(azdo.InvalidParameterError):
            client.update_pull_request(88, REPO)
        with self.assertRaises(TypeError):
            client.update_pull_request(88, REPO, status="completed")
        client = self.make(extra=[("GET", PR_BASE, json_response(pr(status="completed")))])
        with self.assertRaises(abw.ConflictError):
            client.update_pull_request(88, REPO, title="x")
        client = self.make(extra=[("GET", PR_BASE, json_response(pr(targetRefName="refs/heads/main")))])
        with self.assertRaises(azdo.InvalidParameterError):
            client.update_pull_request(88, REPO, title="x")

    def test_comment_body(self):
        client = self.make(real=True)
        prepared = client.add_pull_request_comment(88, "Revisar <script>")
        self.assertEqual(prepared["request"]["body"], {
            "comments": [{"parentCommentId": 0, "content": "Revisar &lt;script&gt;", "commentType": 1}], "status": 1})
        self.approver.decide(True)
        self.assertEqual(client.add_pull_request_comment(operation_id=prepared["operation_id"])["thread_id"], 5)

    def test_http_errors_on_execute(self):
        for status, exc in ((400, azdo.InvalidParameterError), (401, azdo.AuthenticationError),
                            (403, azdo.AuthorizationError), (404, azdo.NotFoundError), (409, abw.ConflictError),
                            (429, azdo.RateLimitError), (500, azdo.UpstreamError)):
            client = self.make(real=True, extra=[("POST", f"{PR_BASE}/threads", raw_response(b"SENSITIVE", status))])
            prepared = client.add_pull_request_comment(88, "x")
            self.approver.decide(True)
            with self.assertRaises(exc, msg=status) as ctx:
                client.add_pull_request_comment(operation_id=prepared["operation_id"])
            self.assertNotIn("SENSITIVE", str(ctx.exception))
            self.assertNotIn(FAKE_PAT, str(ctx.exception))

    def test_missing_credential_for_operation(self):
        client = self.make(credentials={"pipelines": FAKE_PAT})
        with self.assertRaises(azdo.ConfigurationError):
            client.add_pull_request_comment(88, "x")


class RepositoryCreateTests(WriteCase):
    def test_policy_blocks_without_explicit_entry(self):
        client = self.make(real=True)
        cases = [({"name": "tfn-otro-api"}, azdo.InvalidParameterError),           # sin entrada en allowed_names
                 ({"name": "nuevo-api"}, azdo.InvalidParameterError),              # sin prefijo obligatorio
                 ({"name": "tfn-nuevo-api", "project": "OtroProyecto"}, azdo.NotFoundError),
                 ({"name": "tfn-nuevo-api", "default_branch": "release/x"}, azdo.InvalidParameterError),
                 ({"name": "tfn-prod-api"}, azdo.InvalidParameterError),           # ambiente productivo bloqueado
                 ({"name": "../tfn-x"}, azdo.InvalidParameterError),
                 ({"name": ""}, azdo.InvalidParameterError)]
        for kwargs, exc in cases:
            with self.assertRaises(exc, msg=kwargs):
                client.create_repository(**kwargs)
        self.assertEqual(self.approver.requests, [])
        self.assertEqual(self.writes(), [])

    def test_operation_not_enabled_or_empty_section(self):
        base = dict(operations=("run_pipeline",), projects=("TribuFinanciamiento",), repositories=(REPO,),
                    pipelines={}, source_patterns=(), target_branches=(),
                    blocked_environments=dw.DEFAULT_BLOCKED_ENVIRONMENTS)
        client = self.make(real=True, policy=dw.DevOpsWritePolicy(**base))
        with self.assertRaises(azdo.InvalidParameterError):
            client.create_repository(NEW_REPO)
        client = self.make(real=True, policy=dw.DevOpsWritePolicy(**{**base, "operations": ("create_repository",)}))
        with self.assertRaises(azdo.NotFoundError):  # sección repository_creation vacía: ningún proyecto
            client.create_repository(NEW_REPO)
        self.assertEqual(self.writes(), [])

    def test_approval_rejected_or_pending_creates_nothing(self):
        client = self.make(real=True)
        prepared = client.create_repository(NEW_REPO, default_branch="main")
        self.assertEqual(prepared["status"], "pending_approval")
        self.assertEqual(len(self.approver.requests), 1)
        with self.assertRaises(abw.ApprovalRequiredError):  # sin decisión
            client.create_repository(operation_id=prepared["operation_id"])
        self.approver.decide(False)
        with self.assertRaises(abw.ApprovalRequiredError):
            client.create_repository(operation_id=prepared["operation_id"])
        self.assertEqual(self.writes(), [])

    def test_real_write_flag_required(self):
        client = self.make(real=False)
        prepared = client.create_repository(NEW_REPO)
        self.approver.decide(True)
        with self.assertRaises(abw.WriteDisabledError):
            client.create_repository(operation_id=prepared["operation_id"])
        self.assertEqual(self.writes(), [])

    def test_successful_creation(self):
        client = self.make(real=True)
        prepared = client.create_repository("TFN-NUEVO-API", default_branch="main")
        self.assertEqual(prepared["request"]["body"], {"name": NEW_REPO, "project": {"id": "proj-guid-1"}})
        self.approver.decide(True)
        result = client.create_repository(operation_id=prepared["operation_id"])
        self.assertEqual((result["status"], result["repository_id"], result["name"]), ("executed", REPO_ID, NEW_REPO))
        self.assertEqual(result["web_url"],
                         f"https://dev.azure.com/bancoguayaquil/TribuFinanciamiento/_git/{NEW_REPO}")
        self.assertTrue(result["default_branch_applied"])
        text = json.dumps(result)
        self.assertNotIn("@dev.azure.com", text)   # no se devuelve remoteUrl con userinfo
        self.assertNotIn(FAKE_PAT, text)
        writes = self.writes()
        self.assertEqual([(c["method"], c["body"]) for c in writes],
                         [("POST", {"name": NEW_REPO, "project": {"id": "proj-guid-1"}}),
                          ("PATCH", {"defaultBranch": "refs/heads/main"})])
        self.assertEqual(writes[0]["query"]["api-version"], "7.1")
        self.assertTrue(client.create_repository(operation_id=prepared["operation_id"])["replayed"])
        self.assertEqual(len(self.writes()), 2)
        audit = (self.state / "audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(FAKE_PAT, audit)
        self.assertEqual([json.loads(l)["event"] for l in audit.splitlines()], ["prepared", "approved", "executed"])

    def test_duplicate_repository(self):
        client = self.make(extra=[("GET", f"/_apis/git/repositories/{NEW_REPO}", json_response({"id": "x"}))])
        with self.assertRaises(abw.DuplicateError):
            client.create_repository(NEW_REPO)
        self.assertEqual(self.approver.requests, [])

    def test_default_branch_failure_is_reported(self):
        client = self.make(real=True, extra=[("PATCH", f"/_apis/git/repositories/{REPO_ID}",
                                              raw_response(b"SENSITIVE", 400))])
        prepared = client.create_repository(NEW_REPO, default_branch="develop")
        self.approver.decide(True)
        result = client.create_repository(operation_id=prepared["operation_id"])
        self.assertEqual(result["repository_id"], REPO_ID)
        self.assertFalse(result["default_branch_applied"])
        self.assertNotIn("SENSITIVE", json.dumps(result))

    def test_missing_credential(self):
        client = self.make(credentials={"pull_requests": FAKE_PAT})
        with self.assertRaises(azdo.ConfigurationError):
            client.create_repository(NEW_REPO)


class PolicyAndGuardTests(unittest.TestCase):
    def load(self, data):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "p.json").write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return dw.DevOpsWritePolicy.load(tmp / "p.json")

    def test_shipped_policy_allows_nothing(self):
        policy = dw.DevOpsWritePolicy.load()
        self.assertEqual(policy.operations, ())
        self.assertEqual(policy.pipelines, {})
        self.assertEqual(policy.repository_creation["allowed_names"], ())
        state = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, state, ignore_errors=True)
        client = dw.DevOpsWriteClient({"pipelines": FAKE_PAT, "pull_requests": FAKE_PAT}, policy,
                                      abw.OperationStore(state), FakeApprover(), transport=RoutedTransport([]))
        for call in (lambda: client.run_pipeline(pipeline_id=12, branch="develop"),
                     lambda: client.create_pull_request(REPO, "feature/a", "develop", "t"),
                     lambda: client.update_pull_request(88, REPO, title="t"),
                     lambda: client.add_pull_request_comment(88, "t"),
                     lambda: client.create_repository("tfn-nuevo-api")):
            with self.assertRaises(azdo.InvalidParameterError):
                call()

    def test_policy_fails_closed_and_keeps_production_blocked(self):
        for data in ("{", "[]", {"allowed_operations": ["delete_branch"]}, {"projects": ["*"]},
                     {"repositories": ["neo-*"]}, {"pipelines": [{"id": "12"}]},
                     {"pipelines": [{"id": 1, "project": "P", "environment": "dev", "template_parameters": {"a": "b"}}]},
                     {"repository_creation": {"allowed_names": ["tfn-*"]}},
                     {"repository_creation": {"allowed_names": ["otro"], "required_prefix": "tfn-"}},
                     {"repository_creation": {"allowed_names": ["../x"]}},
                     {"repository_creation": {"extra": True}},
                     {"repository_creation": {"allowed_default_branches": ["bad..branch"]}}):
            with self.assertRaises(azdo.ConfigurationError, msg=data):
                self.load(data)
        policy = self.load({"blocked_environment_markers": []})
        self.assertTrue(policy.is_blocked_environment("Produccion"))
        self.assertTrue(policy.is_blocked_environment("deploy-prod"))
        self.assertFalse(policy.is_blocked_environment("dev", "neo-web-fe-ci", "feature/product-list"))

    def test_write_route_and_body_guard(self):
        base = "https://dev.azure.com/bancoguayaquil/TribuFinanciamiento/_apis/"
        dw.assert_allowed_write("POST", base + "pipelines/12/runs", {"resources": {}})
        dw.assert_allowed_write("PATCH", base + f"git/repositories/{REPO}/pullrequests/8", {"title": "x"})
        bad = [("POST", base + "pipelines/12/runs", {"variables": {"x": {"isSecret": True}}}),
               ("POST", base + "pipelines/12/runs", {"yamlOverride": "steps: []"}),
               ("POST", base + "pipelines/12/runs", {"stagesToSkip": ["Approve"]}),
               ("PATCH", base + f"git/repositories/{REPO}/pullrequests/8", {"status": "completed"}),
               ("PATCH", base + f"git/repositories/{REPO}/pullrequests/8", {"completionOptions": {"bypassPolicy": True}}),
               ("PATCH", base + f"git/repositories/{REPO}/pullrequests/8", {"autoCompleteSetBy": {"id": "x"}}),
               ("PATCH", base + f"git/repositories/{REPO}/pullrequests/8", {"targetRefName": "refs/heads/main"}),
               ("DELETE", base + f"git/repositories/{REPO}/pullrequests/8", None),
               ("POST", base + f"git/repositories/{REPO}/refs", [{"name": "refs/heads/x"}]),
               ("POST", base + "policy/configurations", {}),
               ("PUT", base + "pipelines/12", {}),
               ("POST", "https://dev.azure.com/otraorg/P/_apis/pipelines/12/runs", {}),
               ("POST", base + "git/repositories", {"name": "x", "parentRepository": {"id": "y"}}),
               ("POST", base + "git/repositories", {"project": {"id": "p"}}),
               ("PATCH", base + "git/repositories/abc", {"name": "renombrado"}),
               ("PATCH", base + "git/repositories/abc", {"defaultBranch": "refs/heads/x", "isDisabled": True}),
               ("DELETE", base + "git/repositories/abc", None)]
        dw.assert_allowed_write("POST", base + "git/repositories", {"name": "x", "project": {"id": "p"}})
        dw.assert_allowed_write("PATCH", base + "git/repositories/abc", {"defaultBranch": "refs/heads/main"})
        for method, url, body in bad:
            with self.assertRaises(azdo.ConfigurationError, msg=f"{method} {url} {body}"):
                dw.assert_allowed_write(method, url, body)

    def test_default_transport_blocks_without_flag(self):
        url = "https://dev.azure.com/bancoguayaquil/TribuFinanciamiento/_apis/pipelines/12/runs?api-version=7.1"
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(abw.WriteDisabledError):
                dw.devops_write_transport("POST", url, {}, b"{}", 1, 10)
        with mock.patch.dict(os.environ, {dw.REAL_WRITES_ENV: "1"}, clear=True):
            with self.assertRaises(azdo.ConfigurationError):  # cuerpo prohibido, antes de abrir conexión
                dw.devops_write_transport("POST", url, {}, b'{"yamlOverride": "x"}', 1, 10)

    def test_readiness_and_credentials(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            status = dw.write_readiness()
        self.assertFalse(status["ready"])
        self.assertFalse(status["real_writes"])
        state = abw.OperationStore(tempfile.gettempdir())
        with self.assertRaises(azdo.ConfigurationError):
            dw.DevOpsWriteClient({}, POLICY, state, FakeApprover())
        with self.assertRaises(azdo.ConfigurationError):
            dw.DevOpsWriteClient({"pipelines": FAKE_PAT}, POLICY, state, None)

    def test_audit_without_secrets(self):
        state = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, state, ignore_errors=True)
        approver, clock = FakeApprover(), Clock()
        client = dw.DevOpsWriteClient({"pipelines": FAKE_PAT, "pull_requests": FAKE_PAT}, POLICY,
                                      abw.OperationStore(state, clock), approver, transport=RoutedTransport(routes()),
                                      real_writes=True, clock=clock, approval_wait=0)
        prepared = client.add_pull_request_comment(88, "Texto confidencial sintético")
        approver.decide(True)
        client.add_pull_request_comment(operation_id=prepared["operation_id"])
        raw = (state / "audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(FAKE_PAT, raw)
        self.assertNotIn("confidencial", raw)
        self.assertEqual([json.loads(l)["event"] for l in raw.splitlines()], ["prepared", "approved", "executed"])


if __name__ == "__main__":
    unittest.main()
