import json
import shutil
import tempfile
import unittest
from pathlib import Path

import azure_devops as azdo
import sonar
from tests.fakes import RoutedTransport, json_response, raw_response

TOKEN = "synthetic-sonar-token-0000"
KEY = "bg_neo-comercial-web-fe"  # clave sintética de prueba
SHA = "0123456789abcdef0123456789abcdef01234567"
OLD_SHA = "fedcba9876543210fedcba9876543210fedcba98"
POLICY = sonar.SonarPolicy("https://sonarcloud.io", "org-sintetica", {"neo-comercial-web-fe": KEY},
                           sonar.DEFAULT_METRICS)

ANALYSES = json_response({"paging": {"pageIndex": 1, "pageSize": 20, "total": 2}, "analyses": [
    {"key": "a2", "date": "2026-11-03T10:20:00+0000", "revision": SHA},
    {"key": "a1", "date": "2026-11-02T10:20:00+0000", "revision": OLD_SHA}]})


def make(routes, policy=POLICY):
    transport = RoutedTransport(routes)
    return sonar.SonarClient(TOKEN, policy, transport=transport), transport


class PolicyTests(unittest.TestCase):
    def load(self, data):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "s.json").write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return sonar.SonarPolicy.load(tmp / "s.json")

    def test_fails_closed(self):
        good = {"server_url": "https://sonarcloud.io", "organization": "org", "projects": {"repo": "key"}}
        bad_variants = [
            "{", "[]",
            {**good, "projects": {}},
            {**good, "server_url": "http://sonarcloud.io"},
            {**good, "server_url": "https://user:pass@sonarcloud.io"},
            {**good, "server_url": "https://sonarcloud.io?x=1"},
            {**good, "organization": ""},
            {**good, "projects": {"repo": "bad key!"}},
            {**good, "metrics": ["coverage; drop"]},
        ]
        for data in bad_variants:
            with self.assertRaises(azdo.ConfigurationError, msg=data):
                self.load(data)
        self.assertEqual(self.load(good).projects, {"repo": "key"})
        server = self.load({"server_url": "https://sonar.interno.example/sonar", "projects": {"repo": "key"}})
        self.assertIsNone(server.organization)

    def test_shipped_policy_uses_discovery(self):
        # sonar_policy.json actualizado por el operador: comodines en organizaciones y proyectos, solo lectura.
        policy = sonar.SonarPolicy.load()
        self.assertTrue(policy.is_cloud and policy.discovery_enabled)
        self.assertEqual((policy.allowed_organizations, policy.allowed_projects), (("*",), ("*",)))

    def test_unknown_repository(self):
        client, transport = make([])
        with self.assertRaises(azdo.NotFoundError):
            client.get_metrics("otro-repo")
        self.assertEqual(transport.calls, [])


class QualityGateTests(unittest.TestCase):
    GATE = json_response({"projectStatus": {"status": "ERROR", "conditions": [
        {"status": "ERROR", "metricKey": "new_coverage", "comparator": "LT", "periodIndex": 1, "errorThreshold": "80",
         "actualValue": "61.5"},
        {"status": "OK", "metricKey": "new_duplicated_lines_density", "comparator": "GT", "periodIndex": 1,
         "errorThreshold": "3", "actualValue": "1.2"}], "periods": [{"index": 1, "mode": "previous_version"}]}})

    def test_quality_gate_branch_with_commit_verified(self):
        client, transport = make([("GET", "/api/qualitygates/project_status", self.GATE),
                                  ("GET", "/api/project_analyses/search", ANALYSES)])
        result = client.get_quality_gate("neo-comercial-web-fe", branch="develop", commit=SHA[:12])
        call = transport.calls[0]
        self.assertTrue(call["url"].startswith("https://sonarcloud.io/api/qualitygates/project_status?"))
        self.assertEqual((call["query"]["projectKey"], call["query"]["branch"]), (KEY, "develop"))
        self.assertEqual(call["headers"]["Authorization"], "Bearer " + TOKEN)
        self.assertEqual(result["status"], "ERROR")
        self.assertEqual([c["metric"] for c in result["failed_conditions"]], ["new_coverage"])
        self.assertTrue(result["conditions"][0]["new_code"])
        self.assertTrue(result["analysis_verification"]["verified"])
        self.assertEqual(transport.calls[1]["query"]["project"], KEY)

    def test_commit_not_latest_or_missing(self):
        client, _ = make([("GET", "/api/qualitygates/project_status", self.GATE),
                          ("GET", "/api/project_analyses/search", ANALYSES)])
        older = client.get_quality_gate("neo-comercial-web-fe", branch="develop", commit=OLD_SHA)["analysis_verification"]
        self.assertEqual((older["verified"], older["commit_analyzed"]), (False, True))
        missing = client.get_quality_gate("neo-comercial-web-fe", branch="develop", commit="abcdef1")
        self.assertFalse(missing["analysis_verification"]["commit_analyzed"])
        with self.assertRaises(azdo.InvalidParameterError):
            client.get_quality_gate("neo-comercial-web-fe", commit="zzz")

    def test_pull_request_scope(self):
        client, transport = make([("GET", "/api/qualitygates/project_status", self.GATE)])
        result = client.get_quality_gate("neo-comercial-web-fe", pull_request=88, commit=SHA)
        self.assertEqual(transport.calls[0]["query"]["pullRequest"], "88")
        self.assertIsNone(result["analysis_verification"]["verified"])
        self.assertEqual(len(transport.calls), 1)
        for kwargs in ({"branch": "develop", "pull_request": 1}, {"pull_request": "88; drop"}, {"branch": "../x"}):
            with self.assertRaises(azdo.InvalidParameterError, msg=kwargs):
                client.get_quality_gate("neo-comercial-web-fe", **kwargs)

    def test_missing_status_is_not_ok(self):
        client, _ = make([("GET", "/api/qualitygates/project_status", json_response({}))])
        self.assertEqual(client.get_quality_gate("neo-comercial-web-fe")["status"], "NO_DISPONIBLE")


class MetricsTests(unittest.TestCase):
    def test_overall_vs_new_code_and_missing_not_zero(self):
        data = {"component": {"key": KEY, "measures": [
            {"metric": "coverage", "value": "72.4"},
            {"metric": "new_coverage", "periods": [{"index": 1, "value": "61.5"}]},
            {"metric": "duplicated_lines_density", "value": "2.1"},
            {"metric": "new_duplicated_lines_density", "period": {"index": 1, "value": "1.2"}},
            {"metric": "bugs", "value": "0"},
        ]}, "periods": [{"index": 1, "mode": "previous_version", "date": "2026-10-01T00:00:00+0000"}]}
        client, transport = make([("GET", "/api/measures/component", json_response(data))])
        result = client.get_metrics("neo-comercial-web-fe", branch="develop")
        q = transport.calls[0]["query"]
        self.assertEqual((q["component"], q["additionalFields"], q["branch"]), (KEY, "periods", "develop"))
        self.assertEqual(q["metricKeys"].split(","), list(sonar.DEFAULT_METRICS))
        self.assertEqual(result["overall"], {"coverage": "72.4", "duplicated_lines_density": "2.1", "bugs": "0"})
        self.assertEqual(result["new_code"], {"new_coverage": "61.5", "new_duplicated_lines_density": "1.2"})
        self.assertIn("vulnerabilities", result["not_available"])
        self.assertNotIn("vulnerabilities", result["overall"])
        self.assertEqual(result["new_code_period"]["mode"], "previous_version")


class IssuesTests(unittest.TestCase):
    ISSUES = json_response({"paging": {"pageIndex": 1, "pageSize": 2, "total": 5}, "issues": [
        {"key": "i1", "rule": "typescript:S1854", "component": KEY + ":src/app/app.component.ts", "line": 12,
         "message": "Elimine asignación; apiKey = 'SYNTHETICKEY12345'", "issueStatus": "OPEN",
         "impacts": [{"softwareQuality": "MAINTAINABILITY", "severity": "MEDIUM"}]}]})

    def test_branch_new_code_issues(self):
        client, transport = make([("GET", "/api/issues/search", self.ISSUES)])
        result = client.list_issues("neo-comercial-web-fe", branch="develop", software_quality="RELIABILITY",
                                    severity="HIGH", top=2)
        q = transport.calls[0]["query"]
        self.assertEqual((q["componentKeys"], q["organization"], q["sinceLeakPeriod"], q["ps"], q["issueStatuses"]),
                         (KEY, "org-sintetica", "true", "2", "OPEN,CONFIRMED"))
        self.assertEqual((q["impactSoftwareQualities"], q["impactSeverities"]), ("RELIABILITY", "HIGH"))
        issue = result["issues"][0]
        self.assertEqual((issue["file"], issue["line"], issue["status"]), ("src/app/app.component.ts", 12, "OPEN"))
        self.assertNotIn("SYNTHETICKEY12345", str(result))
        self.assertEqual(result["next_page"], 2)

    def test_pull_request_issues_without_since_leak(self):
        client, transport = make([("GET", "/api/issues/search", self.ISSUES)])
        result = client.list_issues("neo-comercial-web-fe", pull_request=88)
        self.assertNotIn("sinceLeakPeriod", transport.calls[0]["query"])
        self.assertTrue(result["new_code_only"])

    def test_invalid_filters(self):
        client, transport = make([])
        for kwargs in ({"software_quality": "BUG"}, {"severity": "CRITICAL"}, {"top": 201}, {"page": 0}):
            with self.assertRaises(azdo.InvalidParameterError, msg=kwargs):
                client.list_issues("neo-comercial-web-fe", **kwargs)
        self.assertEqual(transport.calls, [])


def discovery_policy(**overrides):
    values = dict(allowed_organizations=("*",), denied_organizations=("org-denegada",), allowed_projects=("*",),
                  denied_projects=("org-beta/proyecto-secreto",))
    values.update(overrides)
    return sonar.SonarPolicy("https://sonarcloud.io", **values)


def components(org, keys, total=None):
    return json_response({"paging": {"pageIndex": 1, "pageSize": 500, "total": total or len(keys)},
                          "components": [{"organization": org, "key": k, "name": k.split("_", 1)[-1],
                                          "qualifier": "TRK"} for k in keys]})


def discovery_routes():
    def comps(call):
        org = call["query"]["organization"]
        return {"org-alfa": components("org-alfa", [KEY, "alfa_comun"]),
                "org-beta": components("org-beta", ["beta_mtcrd-perfil-financiero-api-be", "beta_comun",
                                                    "proyecto-secreto"]),
                "org-denegada": components("org-denegada", ["x_y"])}[org]
    return [("GET", "/api/organizations/search", json_response({"organizations": [
                {"key": "org-alfa"}, {"key": "org-beta"}, {"key": "org-denegada"}, {"key": "bad key"}]})),
            ("GET", "/api/components/search", comps)]


class NewPolicySchemaTests(unittest.TestCase):
    def load(self, data):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "s.json").write_text(json.dumps(data), encoding="utf-8")
        return sonar.SonarPolicy.load(tmp / "s.json")

    def test_operator_schema_and_invalid_variants(self):
        base = {"server_url": "https://sonarcloud.io", "allowed_organizations": ["*"], "allowed_projects": ["*"],
                "denied_organizations": [], "denied_projects": [], "read_only": True}
        self.assertTrue(self.load(base).discovery_enabled)
        invalid = [{**base, "allowed_organizations": [""]}, {**base, "allowed_projects": [""]},
                   {**base, "read_only": False}, {**base, "allowed_organizations": []},
                   {**base, "allowed_projects": []}, {**base, "denied_projects": ["a b"]},
                   {**base, "allowed_projects": "*"}, {**base, "allowed_projects": ["o/k/x"]},
                   {**base, "server_url": "https://sonar.interno.example"}]  # Server no admite '*' en proyectos
        for data in invalid:
            with self.assertRaises(azdo.ConfigurationError, msg=data):
                self.load(data)
        explicit = self.load({**base, "allowed_organizations": ["org-alfa"], "allowed_projects": ["org-alfa/k1", "k2"]})
        self.assertTrue(explicit.permits_project("org-alfa", "k1"))
        self.assertTrue(explicit.permits_project("org-alfa", "k2"))
        self.assertFalse(explicit.permits_project("org-alfa", "k3"))
        self.assertFalse(explicit.permits_project("org-otra", "k2"))

    def test_wildcard_is_not_an_organization_key(self):
        policy = discovery_policy()
        self.assertFalse(policy.permits_organization("org-denegada"))
        self.assertTrue(policy.permits_organization("org-alfa"))
        client, transport = make(discovery_routes(), discovery_policy())
        client.list_projects()
        self.assertNotIn("*", {c["query"].get("organization") for c in transport.calls})


class DiscoveryTests(unittest.TestCase):
    def test_discovers_organizations_and_projects_with_policy(self):
        client, transport = make(discovery_routes(), discovery_policy())
        result = client.list_projects()
        org_call = transport.calls_to("/api/organizations/search")[0]
        self.assertEqual(org_call["query"]["member"], "true")
        searched = [c["query"]["organization"] for c in transport.calls_to("/api/components/search")]
        self.assertEqual(searched, ["org-alfa", "org-beta"])  # org denegada y clave inválida excluidas
        self.assertEqual(transport.calls_to("/api/components/search")[0]["query"]["ps"], "500")
        keys = [(p["organization"], p["key"]) for p in result["projects"]]
        self.assertIn(("org-beta", "beta_mtcrd-perfil-financiero-api-be"), keys)
        self.assertNotIn(("org-beta", "proyecto-secreto"), keys)
        self.assertEqual(result["total"], 4)
        self.assertTrue(all(c["method"] == "GET" for c in transport.calls))

    def test_explicit_organizations_skip_org_search(self):
        client, transport = make(discovery_routes(), discovery_policy(allowed_organizations=("org-alfa",)))
        client.list_projects()
        self.assertEqual(transport.calls_to("/api/organizations/search"), [])
        self.assertEqual([c["query"]["organization"] for c in transport.calls], ["org-alfa"])

    def test_pagination_is_bounded(self):
        pages = {1: components("org-alfa", [f"k{i}" for i in range(500)], total=1200),
                 2: components("org-alfa", [f"k{i}" for i in range(500, 1000)], total=1200),
                 3: components("org-alfa", [f"k{i}" for i in range(1000, 1200)], total=1200)}
        client, transport = make([("GET", "/api/components/search", lambda call: pages[int(call["query"]["p"])])],
                                 discovery_policy(allowed_organizations=("org-alfa",)))
        self.assertEqual(client.list_projects(top=10)["total"], 1200)
        self.assertEqual([c["query"]["p"] for c in transport.calls], ["1", "2", "3"])
        client.list_projects()
        self.assertEqual(len(transport.calls), 3)  # caché

    def test_resolution_by_name_key_and_organization(self):
        gate = json_response({"projectStatus": {"status": "OK", "conditions": []}})
        client, transport = make([("GET", "/api/qualitygates/project_status", gate)] + discovery_routes(),
                                 discovery_policy())
        result = client.get_quality_gate("mtcrd-perfil-financiero-api-be")
        self.assertEqual(transport.calls_to("/project_status")[0]["query"]["projectKey"],
                         "beta_mtcrd-perfil-financiero-api-be")
        self.assertEqual(result["status"], "OK")
        with self.assertRaises(azdo.InvalidParameterError) as ctx:  # "comun" existe en dos organizaciones
            client.get_metrics("comun")
        self.assertIn("org-alfa/alfa_comun", str(ctx.exception))
        client.get_quality_gate("comun", organization="org-beta")
        self.assertEqual(transport.calls_to("/project_status")[-1]["query"]["projectKey"], "beta_comun")
        for name in ("proyecto-secreto", "no-existe", "x_y"):
            with self.assertRaises(azdo.NotFoundError, msg=name):
                client.get_metrics(name)
        for org in ("org-denegada", "org-desconocida", "*"):  # organization no permite salir de la política
            with self.assertRaises((azdo.NotFoundError, azdo.InvalidParameterError), msg=org):
                client.get_metrics("comun", organization=org)
        self.assertFalse({c["query"].get("organization") for c in transport.calls} & {"org-denegada", "*"})

    def test_issues_use_discovered_organization(self):
        issues = json_response({"paging": {"total": 0}, "issues": []})
        client, transport = make([("GET", "/api/issues/search", issues)] + discovery_routes(), discovery_policy())
        client.list_issues("beta_mtcrd-perfil-financiero-api-be", branch="main")
        query = transport.calls_to("/api/issues/search")[0]["query"]
        self.assertEqual((query["organization"], query["componentKeys"]), ("org-beta", "beta_mtcrd-perfil-financiero-api-be"))

    def test_token_errors_during_discovery(self):
        for status, exc in ((401, azdo.AuthenticationError), (403, azdo.AuthorizationError)):
            client, _ = make([("GET", "/api/organizations/search", raw_response(b"SECRET", status))], discovery_policy())
            with self.assertRaises(exc) as ctx:
                client.list_projects()
            self.assertNotIn(TOKEN, str(ctx.exception))

    def test_legacy_alias_needs_no_discovery(self):
        client, transport = make([("GET", "/api/measures/component", json_response({"component": {}}))])
        client.get_metrics("neo-comercial-web-fe")
        self.assertEqual([c["path"] for c in transport.calls], ["/api/measures/component"])


class SonarSafetyTests(unittest.TestCase):
    def test_errors_are_safe(self):
        cases = ((401, azdo.AuthenticationError), (302, azdo.AuthenticationError), (403, azdo.AuthorizationError),
                 (404, azdo.NotFoundError), (400, azdo.InvalidParameterError), (429, azdo.RateLimitError),
                 (500, azdo.UpstreamError))
        for status, exc in cases:
            client, _ = make([("GET", "/api/measures/component", raw_response(b"SENSITIVE-BODY", status))])
            with self.assertRaises(exc, msg=status) as ctx:
                client.get_metrics("neo-comercial-web-fe")
            self.assertNotIn("SENSITIVE-BODY", str(ctx.exception))
            self.assertNotIn(TOKEN, str(ctx.exception))

    def test_login_page_is_auth_error(self):
        client, _ = make([("GET", "/api/measures/component", raw_response(b"<html>", 200, "text/html"))])
        with self.assertRaises(azdo.AuthenticationError):
            client.get_metrics("neo-comercial-web-fe")

    def test_server_with_context_path_and_fixed_host(self):
        policy = sonar.SonarPolicy("https://sonar.interno.example/sonar", None, {"neo-comercial-web-fe": KEY},
                                   ("coverage",))
        client, transport = make([("GET", "/sonar/api/measures/component", json_response({"component": {}}))], policy)
        client.get_metrics("neo-comercial-web-fe")
        self.assertTrue(transport.calls[0]["url"].startswith("https://sonar.interno.example/sonar/api/measures/component?"))
        self.assertTrue(all(c["method"] == "GET" for c in transport.calls))

    def test_token_hidden_and_required(self):
        self.assertNotIn(TOKEN, repr(make([])[0]))
        for bad in ("", "a b", None):
            with self.assertRaises(azdo.ConfigurationError):
                sonar.SonarClient(bad, POLICY)


if __name__ == "__main__":
    unittest.main()
