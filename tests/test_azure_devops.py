import base64
import os
import unittest
import urllib.parse
from unittest import mock

import azure_devops as azdo
from tests.fakes import FAKE_PAT, SHA, FakeTransport, json_response, raw_response

REPO = azdo.DEFAULT_REPOSITORY


def make_client(*responses):
    transport = FakeTransport(*responses)
    return azdo.AzureDevOpsClient(FAKE_PAT, transport=transport), transport


class AuthenticationTests(unittest.TestCase):
    def test_basic_auth_with_empty_user(self):
        client, transport = make_client(json_response({"name": REPO, "defaultBranch": "refs/heads/main"}))
        result = client.verify_access()
        expected = "Basic " + base64.b64encode((":" + FAKE_PAT).encode()).decode()
        self.assertEqual(transport.calls[0]["headers"]["Authorization"], expected)
        self.assertEqual(result, {"repository": REPO, "default_branch": "main"})

    def test_explicit_timeout(self):
        client, transport = make_client(json_response({"name": REPO}))
        client.verify_access()
        self.assertEqual(transport.calls[0]["timeout"], azdo.TIMEOUT_SECONDS)

    def test_missing_pat(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(azdo.ConfigurationError):
                azdo.AzureDevOpsClient.from_environment()

    def test_invalid_pat_format(self):
        with self.assertRaises(azdo.ConfigurationError):
            azdo.AzureDevOpsClient("abc def")

    def test_pat_not_in_repr(self):
        client, _ = make_client()
        self.assertNotIn(FAKE_PAT, repr(client))

    def test_https_fixed_host_and_api_version(self):
        client, transport = make_client(json_response({"name": REPO}))
        client.verify_access()
        parts = urllib.parse.urlsplit(transport.calls[0]["url"])
        self.assertEqual(parts.scheme, "https")
        self.assertEqual(parts.hostname, "dev.azure.com")
        self.assertTrue(parts.path.startswith("/bancoguayaquil/TribuFinanciamiento/_apis/git/"))
        self.assertEqual(transport.query()["api-version"], "7.1")

    def test_default_transport_rejects_http(self):
        with self.assertRaises(azdo.ConfigurationError):
            azdo.urllib_transport("http://dev.azure.com/x", {}, 1, 10)


class HttpErrorTests(unittest.TestCase):
    def assert_error(self, response, exc_type):
        client, _ = make_client(response)
        with self.assertRaises(exc_type) as ctx:
            client.list_repositories()
        message = str(ctx.exception)
        self.assertNotIn(FAKE_PAT, message)
        self.assertNotIn("SENSITIVE-BODY", message)
        return ctx.exception

    def test_401(self):
        self.assert_error(raw_response(b"SENSITIVE-BODY", 401), azdo.AuthenticationError)

    def test_302_login_redirect(self):
        self.assert_error(raw_response(b"SENSITIVE-BODY", 302), azdo.AuthenticationError)

    def test_203_sign_in_page(self):
        self.assert_error(raw_response(b"SENSITIVE-BODY", 203, "text/html"), azdo.AuthenticationError)

    def test_200_html_sign_in_page(self):
        self.assert_error(raw_response(b"<html>SENSITIVE-BODY", 200, "text/html"), azdo.AuthenticationError)

    def test_403(self):
        self.assert_error(raw_response(b"SENSITIVE-BODY", 403), azdo.AuthorizationError)

    def test_404(self):
        self.assert_error(raw_response(b"SENSITIVE-BODY", 404), azdo.NotFoundError)

    def test_429_retry_after(self):
        response = raw_response(b"SENSITIVE-BODY", 429)
        response.headers["retry-after"] = "30"
        err = self.assert_error(response, azdo.RateLimitError)
        self.assertEqual(err.retry_after, 30)

    def test_429_retry_after_capped(self):
        response = raw_response(b"", 429)
        response.headers["retry-after"] = "999999"
        err = self.assert_error(response, azdo.RateLimitError)
        self.assertEqual(err.retry_after, azdo.MAX_RETRY_AFTER_SECONDS)

    def test_5xx(self):
        for status in (500, 502, 503, 504):
            self.assert_error(raw_response(b"SENSITIVE-BODY", status), azdo.UpstreamError)

    def test_invalid_json(self):
        self.assert_error(raw_response(b"not json", 200, "application/json"), azdo.UpstreamError)


class AllowlistTests(unittest.TestCase):
    def test_repository_not_allowed_makes_no_request(self):
        client, transport = make_client()
        for repo in ("otro-repo", "../neo-comercial-web-fe", "neo-comercial-web-fe/../x", "https://evil.example/x"):
            with self.assertRaises(azdo.InvalidParameterError):
                client.list_branches(repository=repo)
        self.assertEqual(transport.calls, [])

    def test_repository_case_insensitive_canonical(self):
        self.assertEqual(azdo.validate_repository("NEO-COMERCIAL-WEB-FE"), REPO)
        self.assertEqual(azdo.validate_repository(None), REPO)

    def test_list_repositories_filters_to_allowlist(self):
        client, _ = make_client(json_response({"value": [
            {"name": REPO, "id": "1", "defaultBranch": "refs/heads/main"},
            {"name": "repo-no-autorizado", "id": "2"},
        ]}))
        result = client.list_repositories()
        self.assertEqual([r["name"] for r in result["repositories"]], [REPO])
        self.assertEqual(result["organization"], "bancoguayaquil")
        self.assertEqual(result["project"], "TribuFinanciamiento")

    def test_client_has_no_org_or_url_parameters(self):
        # v0.7: 'project' es opcional y no permite salir del alcance (ver test_project_cannot_escape_single_project).
        import inspect
        for name in ("list_repositories", "list_branches", "list_files", "read_file", "get_commit"):
            params = inspect.signature(getattr(azdo.AzureDevOpsClient, name)).parameters
            self.assertFalse({"organization", "url", "base_url"} & set(params), name)

    def test_project_cannot_escape_single_project(self):
        client, transport = make_client()
        for project in ("OtroProyecto", "../TribuFinanciamiento", "*"):
            for call in (lambda: client.list_branches(project=project), lambda: client.list_repositories(project=project),
                         lambda: client.read_file("/a.ts", project=project), lambda: client.get_commit(SHA, project=project)):
                with self.assertRaises(azdo.InvalidParameterError, msg=project):
                    call()
        self.assertEqual(transport.calls, [])


class MaliciousInputTests(unittest.TestCase):
    BAD_PATHS = [
        "../etc/passwd", "/src/../../secret", "/src/./x", "\\windows\\system32", "/a%2e%2e/b",
        "/a?x=1", "/a#frag", "https://evil.example/x", "C:/x", "/a\x00b", "/a\nb", "//double", "/" + "a" * 500,
    ]

    def test_bad_paths_rejected(self):
        for path in self.BAD_PATHS:
            with self.assertRaises(azdo.InvalidParameterError, msg=repr(path)):
                azdo.validate_path(path)

    def test_bad_paths_never_reach_http(self):
        client, transport = make_client()
        for path in self.BAD_PATHS:
            with self.assertRaises(azdo.InvalidParameterError):
                client.list_files(path=path)
        self.assertEqual(transport.calls, [])

    def test_valid_path_is_query_encoded(self):
        client, transport = make_client(json_response({"value": []}))
        client.list_files(path="/src/app & x")
        self.assertEqual(transport.query()["scopePath"], "/src/app & x")
        self.assertNotIn(" ", transport.calls[0]["url"])

    def test_bad_branches(self):
        for branch in ("../main", "-x", "a..b", "a//b", "a/", "x.lock", "refs/heads/../x", "a b", "a;rm", ""):
            with self.assertRaises(azdo.InvalidParameterError, msg=repr(branch)):
                azdo.validate_branch(branch)

    def test_good_branches(self):
        self.assertEqual(azdo.validate_branch("refs/heads/feature/ABC-123_x.y"), "feature/ABC-123_x.y")

    def test_bad_commit_ids(self):
        for sha in ("abc", SHA[:-1], SHA + "0", "g" * 40, "../" + SHA[:37]):
            with self.assertRaises(azdo.InvalidParameterError):
                azdo.validate_commit_id(sha)

    def test_bad_continuation_token(self):
        for token in ("a&b=c", "a b", "x" * 600, "a\nb"):
            with self.assertRaises(azdo.InvalidParameterError):
                azdo.validate_continuation_token(token)

    def test_limits(self):
        for value in (0, -1, azdo.MAX_RESULTS + 1, True, "10"):
            with self.assertRaises(azdo.InvalidParameterError):
                azdo.validate_limit(value, 10, azdo.MAX_RESULTS, "top")

    def test_depth_limit(self):
        client, transport = make_client()
        with self.assertRaises(azdo.InvalidParameterError):
            client.list_files(depth=azdo.MAX_DEPTH + 1)
        self.assertEqual(transport.calls, [])


class ReadFileTests(unittest.TestCase):
    def meta(self, **extra):
        payload = {"path": "/src/app.ts", "gitObjectType": "blob", "commitId": SHA, "contentMetadata": {}}
        payload.update(extra)
        return json_response(payload)

    def test_reads_utf8_text(self):
        client, transport = make_client(self.meta(), raw_response("const a = 'ñ';\n".encode("utf-8")))
        result = client.read_file("/src/app.ts", version="main")
        self.assertEqual(result["content"], "const a = 'ñ';\n")
        self.assertEqual(result["encoding"], "utf-8")
        self.assertEqual(transport.calls[1]["max_bytes"], azdo.MAX_FILE_BYTES)
        self.assertEqual(transport.query(1)["versionDescriptor.versionType"], "branch")

    def test_utf8_bom_and_utf16(self):
        client, _ = make_client(self.meta(), raw_response(b"\xef\xbb\xbfhola"))
        self.assertEqual(client.read_file("/a.txt")["content"], "hola")
        client, _ = make_client(self.meta(), raw_response("hola".encode("utf-16")))
        result = client.read_file("/a.txt")
        self.assertEqual((result["content"], result["encoding"]), ("hola", "utf-16"))

    def test_large_file_rejected(self):
        client, _ = make_client(self.meta(), raw_response(b"a" * (azdo.MAX_FILE_BYTES + 10)))
        with self.assertRaises(azdo.ContentRejectedError):
            client.read_file("/big.txt")

    def test_binary_by_nul_bytes(self):
        client, _ = make_client(self.meta(), raw_response(b"\x89PNG\x00\x00\x01"))
        with self.assertRaises(azdo.ContentRejectedError):
            client.read_file("/img.dat")

    def test_binary_by_metadata_skips_content_download(self):
        client, transport = make_client(self.meta(contentMetadata={"isBinary": True}))
        with self.assertRaises(azdo.ContentRejectedError):
            client.read_file("/lib.dll")
        self.assertEqual(len(transport.calls), 1)

    def test_invalid_encoding(self):
        client, _ = make_client(self.meta(), raw_response(b"caf\xe9"))
        with self.assertRaises(azdo.ContentRejectedError):
            client.read_file("/latin1.txt")

    def test_folder_rejected(self):
        client, _ = make_client(self.meta(isFolder=True, gitObjectType="tree"))
        with self.assertRaises(azdo.ContentRejectedError):
            client.read_file("/src")

    def test_missing_file(self):
        client, _ = make_client(raw_response(b"", 404))
        with self.assertRaises(azdo.NotFoundError):
            client.read_file("/no-existe.ts")

    def test_root_rejected(self):
        client, transport = make_client()
        with self.assertRaises(azdo.InvalidParameterError):
            client.read_file("/")
        self.assertEqual(transport.calls, [])

    def test_sensitive_files_blocked_without_request(self):
        client, transport = make_client()
        for path in ("/.env", "/config/.env.production", "/certs/server.pem", "/k/id_rsa", "/.npmrc",
                     "/app/client-secret.json", "/deploy/prod.pfx", "/infra/main.tfvars"):
            with self.assertRaises(azdo.ContentRejectedError, msg=path):
                client.read_file(path)
        self.assertEqual(transport.calls, [])

    def test_secrets_redacted(self):
        body = (
            'const apiKey = "SYNTHETICVALUE123456";\n'
            "conn=Server=x;Password=Synthetic123;\n"
            "url=https://user:synthpass@host/x\n"
            "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"
            "password: string;\n"
        ).encode()
        client, _ = make_client(self.meta(), raw_response(body))
        result = client.read_file("/src/config.ts")
        content = result["content"]
        for secret in ("SYNTHETICVALUE123456", "Synthetic123", "synthpass", "AAAA"):
            self.assertNotIn(secret, content)
        self.assertIn("password: string;", content)  # tipo TypeScript corto: no se redacta
        self.assertGreaterEqual(result["redactions"], 4)


class PaginationAndLimitTests(unittest.TestCase):
    def test_branches_pagination(self):
        first = json_response({"value": [{"name": "refs/heads/main", "objectId": SHA}]},
                              headers={"x-ms-continuationtoken": "TOKEN_2"})
        second = json_response({"value": [{"name": "refs/heads/dev", "objectId": SHA}]})
        client, transport = make_client(first, second)
        page1 = client.list_branches(top=1)
        self.assertEqual(page1["branches"], [{"name": "main", "object_id": SHA}])
        self.assertEqual(page1["continuation_token"], "TOKEN_2")
        page2 = client.list_branches(top=1, continuation_token=page1["continuation_token"])
        self.assertEqual(transport.query()["continuationToken"], "TOKEN_2")
        self.assertEqual(transport.query()["$top"], "1")
        self.assertIsNone(page2["continuation_token"])

    def test_branches_respect_top_even_if_server_returns_more(self):
        many = [{"name": f"refs/heads/b{i}", "objectId": SHA} for i in range(10)]
        client, _ = make_client(json_response({"value": many}))
        self.assertEqual(len(client.list_branches(top=3)["branches"]), 3)

    def test_branch_output_has_no_creator_data(self):
        client, _ = make_client(json_response({"value": [
            {"name": "refs/heads/main", "objectId": SHA, "creator": {"uniqueName": "persona@example.test"}}]}))
        self.assertNotIn("example.test", str(client.list_branches()))

    def test_list_files_truncation_and_depth(self):
        items = [{"path": "/src", "isFolder": True}]
        items += [{"path": f"/src/f{i}.ts"} for i in range(5)]
        items += [{"path": "/src/a/b/c/deep.ts"}, {"path": "/other/x.ts"}]
        client, transport = make_client(json_response({"value": items}))
        result = client.list_files(path="/src", depth=2, max_results=3)
        self.assertEqual(transport.query()["recursionLevel"], "Full")
        self.assertEqual(len(result["entries"]), 3)
        self.assertTrue(result["truncated"])
        paths = [e["path"] for e in result["entries"]]
        self.assertNotIn("/src/a/b/c/deep.ts", paths)
        self.assertNotIn("/other/x.ts", paths)

    def test_list_files_one_level(self):
        client, transport = make_client(json_response({"value": [{"path": "/", "isFolder": True},
                                                                 {"path": "/src", "isFolder": True}]}))
        result = client.list_files()
        self.assertEqual(transport.query()["recursionLevel"], "OneLevel")
        self.assertEqual(result["entries"], [{"path": "/src", "type": "folder"}])
        self.assertFalse(result["truncated"])

    def test_response_too_large(self):
        client, transport = make_client(raw_response(b"[" * (azdo.MAX_RESPONSE_BYTES + 5), 200, "application/json"))
        with self.assertRaises(azdo.ResponseTooLargeError):
            client.list_files(path="/", depth=3)
        self.assertEqual(transport.calls[0]["max_bytes"], azdo.MAX_RESPONSE_BYTES)

    def test_commit_minimization_and_limits(self):
        payload = {
            "commitId": SHA, "parents": [SHA],
            "author": {"name": "Persona Sintetica", "email": "persona@example.test", "date": "2026-01-01T00:00:00Z"},
            "committer": {"name": "Persona Sintetica", "email": "persona@example.test", "date": "2026-01-01T00:00:00Z"},
            "comment": "x" * (azdo.MAX_COMMENT_CHARS + 50),
            "changes": [{"item": {"path": f"/f{i}"}, "changeType": "edit"} for i in range(20)],
        }
        client, transport = make_client(json_response(payload))
        result = client.get_commit(SHA.upper(), max_changes=5)
        self.assertEqual(transport.query()["changeCount"], "5")
        self.assertTrue(transport.path().endswith("/commits/" + SHA))
        self.assertEqual(len(result["changes"]), 5)
        self.assertTrue(result["comment_truncated"])
        self.assertNotIn("example.test", str(result))
        self.assertNotIn("Persona", str(result))


class ReadOnlyTests(unittest.TestCase):
    def test_client_exposes_only_read_operations(self):
        public = {n for n in dir(azdo.AzureDevOpsClient) if not n.startswith("_")}
        self.assertEqual(public, {"from_environment", "verify_access", "list_repositories", "list_branches",
                                  "list_files", "read_file", "get_commit"})

    def test_transport_is_get_only(self):
        import inspect
        source = inspect.getsource(azdo)
        self.assertIn('method="GET"', source)
        for verb in ('"POST"', '"PUT"', '"PATCH"', '"DELETE"'):
            self.assertNotIn(verb, source)


if __name__ == "__main__":
    unittest.main()
