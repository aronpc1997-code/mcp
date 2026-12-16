"""MCP Control Center: configuración, credenciales, procesos, seguridad HTTP y rollback (simulado, sin red)."""
import http.client
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from control_center import app, config, processes, vault as vaultmod

PAT = "fakepat" + "x" * 45
KEY = "sk-fake-control-plane-key-123456"
ALL_SECRETS = {"AZURE_DEVOPS_PAT": PAT, "CONTROL_PLANE_API_KEY": KEY, "SONAR_TOKEN": "squ_fake_token_123456"}


class StateDirCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.env = mock.patch.dict(os.environ, {"MCP_CC_STATE_DIR": str(self.tmp / "state"),
                                                "APPDATA": str(self.tmp / "appdata")})
        self.env.start()
        self.mcp_json = self.tmp / ".mcp.json"
        shutil.copy(config.MCP_JSON, self.mcp_json)
        self.mcp_patch = mock.patch.object(config, "MCP_JSON", self.mcp_json)
        self.mcp_patch.start()

    def tearDown(self):
        self.mcp_patch.stop()
        self.env.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)


# --- configuración ---------------------------------------------------------------------------------------------

class ConfigTests(StateDirCase):
    def test_defaults_mirror_current_usage_and_are_unconfirmed(self):
        cfg = config.default_config()
        self.assertEqual(cfg["port"], 4321)
        self.assertEqual(set(config.enabled(cfg, "chatgpt")), set(config.CURRENT_CHATGPT))
        self.assertEqual(cfg["confirmations"], {"chatgpt": {}, "claude": {}})
        self.assertFalse(cfg["autostart"]["chatgpt"])

    def test_validate_rejects_bad_values_and_unknown_capabilities(self):
        for bad in ({"port": 80}, {"port": "4321"}, {"log_level": "trace"}, {"tunnel": {"path": "C:/x/cmd.exe"}},
                    {"profiles": {"chatgpt": {"capabilities": {"delete_everything": True}}}},
                    {"autostart": {"retries": 99}}):
            with self.assertRaises(config.ConfigError, msg=bad):
                config.validate({**config.default_config(), **bad})

    def test_validate_drops_unknown_keys_including_secrets(self):
        cfg = config.validate({**config.default_config(), "AZURE_DEVOPS_PAT": PAT})
        self.assertNotIn(PAT, json.dumps(cfg))

    def test_flag_env_matches_launcher_and_never_devops_real_writes(self):
        env = config.flag_env(list(config.CAP_BY_KEY))
        self.assertEqual(env["AZDO_BOARDS_REAL_WRITES"], "1")
        self.assertEqual(env["AZDO_WIKI_REAL_WRITES"], "1")
        self.assertNotIn("AZDO_DEVOPS_REAL_WRITES", env)
        self.assertEqual(config.flag_env(["wiki"]), {"AZDO_ENABLE_WIKI": "1"})

    def test_dependencies_and_credentials(self):
        rep = config.dependency_report(["boards", "wiki_write", "sql"])
        self.assertEqual(rep["errors"], [])
        self.assertTrue(any("find_work_item_repositories" in w for w in rep["warnings"]))
        self.assertTrue(any("aprobación" in w for w in rep["warnings"]))
        self.assertEqual(config.required_credentials("chatgpt", ["sonar"]),
                         ["CONTROL_PLANE_API_KEY", "AZURE_DEVOPS_PAT", "SONAR_TOKEN"])
        self.assertEqual(config.required_credentials("claude", ["wiki"]), ["AZURE_DEVOPS_PAT"])

    def test_diff_and_phrases(self):
        old = config.default_config()
        new = json.loads(json.dumps(old))
        new["profiles"]["chatgpt"]["capabilities"]["devops_write"] = True
        new["profiles"]["chatgpt"]["capabilities"]["read_file"] = False
        d = config.diff(old, new)
        self.assertEqual((d["chatgpt"]["added"], d["chatgpt"]["removed"]), (["devops_write"], ["read_file"]))
        self.assertTrue(d["chatgpt"]["restart"])
        self.assertFalse(d["claude"]["restart"])
        missing = config.check_phrases(new, "chatgpt", {"devops_write": "preparar-escritura-devops"}, ["devops_write"])
        self.assertEqual(missing, ["devops_write"])  # sensible a mayúsculas, como start-mcp.ps1
        missing = config.check_phrases(new, "chatgpt", {"devops_write": "PREPARAR-ESCRITURA-DEVOPS",
                                                        "wiki": "HABILITAR-WIKI"}, ["devops_write"])
        self.assertEqual(missing, [])
        self.assertIn("wiki", new["confirmations"]["chatgpt"])  # confirmación opcional registrada
        new["profiles"]["chatgpt"]["capabilities"]["wiki"] = False
        config.check_phrases(new, "chatgpt", {}, [])
        self.assertNotIn("wiki", new["confirmations"]["chatgpt"])  # al deshabilitar se pierde

    def test_save_backup_and_restore(self):
        first = config.default_config()
        self.assertIsNone(config.save(first))
        second = json.loads(json.dumps(first))
        second["port"] = 5555
        backup = config.save(second)
        self.assertTrue(backup.exists())
        self.assertEqual(config.load()["port"], 5555)
        self.assertEqual(config.restore(backup)["port"], 4321)

    def test_write_claude_caps_keeps_other_entries_and_backs_up(self):
        before = json.loads(self.mcp_json.read_text(encoding="utf-8"))
        backup = config.write_claude_caps(["wiki"])
        after = json.loads(self.mcp_json.read_text(encoding="utf-8"))
        server = after["mcpServers"]["azurebg-local"]
        self.assertEqual(server["env"], {"AZDO_ENABLE_WIKI": "1"})
        self.assertEqual(server["command"], before["mcpServers"]["azurebg-local"]["command"])
        self.assertEqual(json.loads(backup.read_text(encoding="utf-8")), before)
        self.assertEqual(config.claude_caps_from_mcp_json(), ["wiki"])


# --- credenciales ----------------------------------------------------------------------------------------------

class ConnectorTests(unittest.TestCase):
    def test_core_uses_active_connector(self):
        from control_center import connectors, vault as vaultmod
        conn = connectors.get()
        self.assertIs(config.CONNECTOR, conn)
        self.assertEqual(vaultmod.SERVICE, "MCP-LOCAL-AZUREBG")  # claude_launcher.py depende de este prefijo
        self.assertEqual(config.CAPABILITIES, conn.capabilities)
        self.assertNotIn("AZDO_DEVOPS_REAL_WRITES", config.flag_env([c["key"] for c in config.CAPABILITIES]))
        self.assertIn("AZDO_DEVOPS_REAL_WRITES", config.FLAG_VARS)
        with self.assertRaises(KeyError):
            connectors.get("desconocido")

    def test_brand_is_separate_from_connector(self):
        from control_center import branding
        text = (branding.BRAND_DIR / "brand.json").read_text(encoding="utf-8").lower()
        for word in ("azure", "guayaquil", "azurebg"):
            self.assertNotIn(word, text)
        self.assertIsNone(branding.asset_path("../brand.json"))
        self.assertIsNotNone(branding.asset_path(branding.load_brand()["assets"]["logo"]))


class VaultTests(unittest.TestCase):
    def test_validation_and_summary_never_contains_values(self):
        v = vaultmod.MemoryVault(ALL_SECRETS)
        for bad in ("", "  ", "a b", "x" * 5000):
            with self.assertRaises(vaultmod.VaultError):
                v.set("AZURE_DEVOPS_PAT", bad)
        with self.assertRaises(vaultmod.VaultError):
            v.set("OTRA", "valor")
        text = json.dumps(vaultmod.summary(v))
        for secret in ALL_SECRETS.values():
            self.assertNotIn(secret, text)

    def test_claude_override_and_missing(self):
        v = vaultmod.MemoryVault({"AZURE_DEVOPS_PAT": PAT, "CLAUDE_AZURE_DEVOPS_PAT": "claudepat123456"})
        env, missing = vaultmod.secrets_for(v, "claude", ["AZURE_DEVOPS_PAT", "SONAR_TOKEN"])
        self.assertEqual(env, {"AZURE_DEVOPS_PAT": "claudepat123456"})
        self.assertEqual(missing, ["SONAR_TOKEN"])
        env, _ = vaultmod.secrets_for(v, "chatgpt", ["AZURE_DEVOPS_PAT"])
        self.assertEqual(env["AZURE_DEVOPS_PAT"], PAT)


# --- procesos --------------------------------------------------------------------------------------------------

class FakeInspector:
    def __init__(self, procs=None):
        self.procs = list(procs or [])

    def list(self):
        return list(self.procs)

    def invalidate(self):
        pass


def ok_runner(args, env, timeout=0, stdin=None):
    return SimpleNamespace(returncode=0, stdout="", stderr="")


class ManagerCase(StateDirCase):
    def setUp(self):
        super().setUp()
        tunnel = self.tmp / "tools" / "tunnel-client.exe"
        tunnel.parent.mkdir(parents=True)
        tunnel.write_bytes(b"")
        profile = self.tmp / "appdata" / "tunnel-client" / "azurebg-local-stdio.yaml"
        profile.parent.mkdir(parents=True)
        profile.write_text('control_plane:\n  api_key: "env:CONTROL_PLANE_API_KEY"\n', encoding="utf-8")
        cfg = config.default_config()
        cfg["tunnel"]["path"] = str(tunnel)
        for key in config.enabled(cfg, "chatgpt"):
            cfg["confirmations"]["chatgpt"][key] = "2026-12-13T00:00:00"
        config.save(cfg)
        self.cfg = config.load()
        self.vault = vaultmod.MemoryVault(ALL_SECRETS)
        self.inspector = FakeInspector()
        self.popen_calls, self.killed = [], []
        self.runner = ok_runner
        self.wait = mock.patch.object(processes, "HEALTH_WAIT_SECONDS", 0.2)
        self.wait.start()
        self.addCleanup(self.wait.stop)

    def popen(self, args, **kwargs):
        self.popen_calls.append({"args": args, **kwargs})
        self.inspector.procs.append({"pid": 4242, "ppid": 1, "role": "tunnel", "profile": "azurebg-local-stdio",
                                     "created": "2026-12-13T10:00:00"})
        self.inspector.procs.append({"pid": 4243, "ppid": 4242, "role": "server", "profile": "", "created": "x"})
        return SimpleNamespace(pid=4242)

    def manager(self):
        return processes.ChatGPTManager(self.vault, self.inspector, lambda: self.cfg, popen=self.popen,
                                        runner=lambda *a, **k: self.runner(*a, **k), killer=self.kill)

    def kill(self, pid):
        self.killed.append(pid)
        self.inspector.procs = [p for p in self.inspector.procs if p["pid"] not in (pid, pid + 1)]


class ChatGPTManagerTests(ManagerCase):
    def test_start_passes_secrets_only_in_env_and_records_launch(self):
        with mock.patch.dict(os.environ, {"AZURE_DEVOPS_PAT": "heredado-no-debe-usarse", "AZDO_DEVOPS_REAL_WRITES": "1"}):
            self.manager().start("prueba")
        call = self.popen_calls[0]
        args_text = " ".join(call["args"])
        for secret in ALL_SECRETS.values():
            self.assertNotIn(secret, args_text)
        self.assertIn("--health.url-file", call["args"])
        self.assertEqual(call["env"]["AZURE_DEVOPS_PAT"], PAT)
        self.assertEqual(call["env"]["CONTROL_PLANE_API_KEY"], KEY)
        self.assertNotIn("AZDO_DEVOPS_REAL_WRITES", call["env"])
        self.assertEqual(call["env"]["AZDO_WIKI_REAL_WRITES"], "1")
        launch = json.loads((config.state_dir() / "chatgpt" / "launch.json").read_text(encoding="utf-8"))
        self.assertEqual((launch["pid"], launch["created"]), (4242, "2026-12-13T10:00:00"))
        status = self.manager().status()
        self.assertEqual((status["state"], status["managed"], status["process"]), ("proceso_iniciado", True, True))
        self.assertFalse(status["local"])  # sin /healthz no se declara disponible

    def test_repeated_start_does_not_duplicate(self):
        m = self.manager()
        m.start()
        with self.assertRaises(RuntimeError):
            m.start()
        self.assertEqual(len(self.popen_calls), 1)

    def test_external_tunnel_blocks_start_and_cannot_be_stopped(self):
        self.inspector.procs = [{"pid": 999, "ppid": 1, "role": "tunnel", "profile": "azurebg-local-stdio", "created": "y"}]
        m = self.manager()
        self.assertEqual(m.status()["state"], "externo")
        with self.assertRaises(RuntimeError):
            m.start()
        with self.assertRaises(RuntimeError):
            m.stop()
        self.assertEqual(self.killed, [])

    def test_stop_only_kills_own_process(self):
        m = self.manager()
        m.start()
        self.inspector.procs.append({"pid": 777, "ppid": 1, "role": "claude", "profile": "", "created": "z"})
        m.stop()
        self.assertEqual(self.killed, [4242])
        self.assertTrue(any(p["pid"] == 777 for p in self.inspector.procs))

    def test_unconfirmed_capability_blocks_start(self):
        self.cfg["confirmations"]["chatgpt"].pop("boards_write")
        with self.assertRaises(RuntimeError) as ctx:
            self.manager().start()
        self.assertIn("confirmaciones", str(ctx.exception))
        self.assertEqual(self.popen_calls, [])

    def test_missing_credentials(self):
        self.vault.delete("CONTROL_PLANE_API_KEY")
        with self.assertRaises(RuntimeError) as ctx:
            self.manager().start()
        self.assertIn("CONTROL_PLANE_API_KEY", str(ctx.exception))

    def test_expired_credentials_not_retryable_and_redacted(self):
        self.runner = lambda args, env, *a, **k: SimpleNamespace(
            returncode=2, stdout="", stderr=f"[ERROR] Validacion Azure DevOps fallida (authentication): token {PAT}")
        with self.assertRaises(RuntimeError) as ctx:
            self.manager().start()
        self.assertFalse(getattr(ctx.exception, "retryable", False))
        self.assertIn("expirada", str(ctx.exception))
        state = (config.state_dir() / "chatgpt" / "state.json").read_text(encoding="utf-8")
        self.assertNotIn(PAT, state)
        self.assertEqual(self.popen_calls, [])

    def test_azure_unavailable_is_retryable(self):
        self.runner = lambda args, env, *a, **k: SimpleNamespace(
            returncode=2, stdout="", stderr="[ERROR] Validacion Azure DevOps fallida (upstream): sin respuesta")
        with self.assertRaises(RuntimeError) as ctx:
            self.manager().start()
        self.assertTrue(ctx.exception.retryable)

    def test_preflight_runs_module_checks_like_launcher(self):
        calls = []
        self.runner = lambda args, env, *a, **k: calls.append(args) or SimpleNamespace(returncode=0, stdout="", stderr="")
        self.manager().start()
        self.assertIn(["azure_wiki.py", "--check-auth", "--write"], calls)
        self.assertIn(["azure_boards_write.py", "--check-auth"], calls)
        self.assertIn(["sonar.py", "--check-auth"], calls)
        self.assertNotIn(["devops_write.py", "--check"], calls)

    def test_profile_without_env_reference_is_rejected(self):
        (self.tmp / "appdata" / "tunnel-client" / "azurebg-local-stdio.yaml").write_text("api_key: sk-literal", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            self.manager().start()


class HelperTests(unittest.TestCase):
    def test_base_env_strips_secrets_and_flags(self):
        with mock.patch.dict(os.environ, {"AZURE_DEVOPS_PAT": "x", "SONAR_TOKEN": "y", "AZDO_ENABLE_WIKI": "1",
                                          "MCP_CC_STATE_DIR": "z", "PATH": "p"}):
            env = processes.base_env({"AZDO_ENABLE_BOARDS": "1"})
        self.assertEqual({k for k in env if k in ("AZURE_DEVOPS_PAT", "SONAR_TOKEN", "AZDO_ENABLE_WIKI", "MCP_CC_STATE_DIR")}, set())
        self.assertEqual((env["AZDO_ENABLE_BOARDS"], env["PATH"]), ("1", "p"))

    def test_probe_parses_health_check(self):
        health = {"version": "0.10.0", "repos_scope": "multi_project", "wiki_write_enabled": False,
                  "wiki_write_unavailable_reasons": ["falta aprobador"], "wiki_enabled": True}
        out = "\n".join(json.dumps(m) for m in (
            {"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {"version": "0.10.0"}}},
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "health_check"}, {"name": "list_wikis"}]}},
            {"jsonrpc": "2.0", "id": 3, "result": {"structuredContent": health, "content": []}}))
        r = processes.probe_server({}, runner=lambda *a, **k: SimpleNamespace(returncode=0, stdout=out, stderr=""))
        self.assertTrue(r["ok"])
        self.assertTrue(r["effective"]["repos_multi"] and r["effective"]["wiki"])
        self.assertFalse(r["effective"]["wiki_write"])
        self.assertEqual(r["reasons"]["wiki_write"], ["falta aprobador"])

    def test_probe_failure(self):
        r = processes.probe_server({"AZURE_DEVOPS_PAT": PAT}, runner=lambda *a, **k: SimpleNamespace(
            returncode=1, stdout="", stderr=f"Traceback ... {PAT}"))
        self.assertFalse(r["ok"])
        self.assertNotIn(PAT, json.dumps(r))

    def test_logs_parse_and_redact(self):
        tmp = Path(tempfile.mkdtemp())
        with mock.patch.dict(os.environ, {"MCP_CC_STATE_DIR": str(tmp)}):
            (tmp / "chatgpt").mkdir(parents=True)
            (tmp / "chatgpt" / "tunnel.log").write_text(
                json.dumps({"time": "2026-12-13T10:00:00Z", "level": "error", "msg": f"fallo con {KEY}"}) + "\n" +
                json.dumps({"time": "2026-12-13T10:00:01Z", "level": "info", "msg": "poll ok", "channel": "main"}) + "\n",
                encoding="utf-8")
            items = processes.read_logs("chatgpt", 50, processes.Redactor([KEY]))
            with self.assertRaises(ValueError):
                processes.read_logs("../../etc", 10, processes.Redactor())
        self.assertEqual(items[0]["message"], "poll ok channel=main")
        self.assertTrue(items[1]["error"])
        self.assertNotIn(KEY, json.dumps(items))
        shutil.rmtree(tmp, ignore_errors=True)

    def test_classify_failure(self):
        self.assertFalse(processes.classify_failure("(authentication) 401")[1])
        self.assertTrue(processes.classify_failure("(upstream) timed out")[1])


# --- HTTP: seguridad, aplicación de cambios y rollback -----------------------------------------------------------

class FakeChatGPT:
    def __init__(self):
        self.running, self.fail_start, self.calls = True, False, []

    def status(self):
        return {"state": "conectado" if self.running else "detenido", "managed": self.running, "process": self.running,
                "local": self.running, "connected": self.running, "pid": 1 if self.running else None}

    def _launch(self):
        return {"capabilities": []}

    def restart(self, reason):
        self.calls.append(("restart", reason))
        if self.fail_start:
            self.running = False
            raise RuntimeError("salud no alcanzada")
        return self.status()

    def start(self, reason):
        self.calls.append(("start", reason))
        self.running = True
        return self.status()

    def stop(self, reason):
        self.calls.append(("stop", reason))
        self.running = False
        return self.status()


class HttpCase(StateDirCase):
    def setUp(self):
        super().setUp()
        cfg = config.default_config()
        for key in config.enabled(cfg, "chatgpt"):
            cfg["confirmations"]["chatgpt"][key] = "2026-12-13T00:00:00"
        config.save(cfg)
        self.vault = vaultmod.MemoryVault(ALL_SECRETS)
        self.chat = FakeChatGPT()
        with mock.patch.object(app, "autostart_task_status", lambda: {"registered": False}):
            self.cc = app.ControlCenter(vault=self.vault, inspector=FakeInspector(), chatgpt=self.chat, port=0,
                                        token="t" * 43)
        app.setup_logging(self.cc)
        from http.server import ThreadingHTTPServer
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), app.make_handler(self.cc))
        self.cc.port = self.httpd.server_address[1]
        self.httpd.RequestHandlerClass = app.make_handler(self.cc)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.host = f"127.0.0.1:{self.cc.port}"
        self.task = mock.patch.object(app, "autostart_task_status", lambda: {"registered": False})
        self.task.start()
        self.addCleanup(self.task.stop)

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        import logging
        for h in logging.getLogger("control_center").handlers:
            h.close()
        super().tearDown()

    def req(self, method, path, body=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.cc.port, timeout=10)
        hdrs = {"Host": self.host, **(headers or {})}
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        if data is not None and "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        conn.close()
        try:
            parsed = json.loads(payload)
        except ValueError:
            parsed = payload
        return resp.status, parsed, resp

    def login(self):
        status, data, resp = self.req("POST", "/api/login", {"token": "t" * 43}, {"Origin": f"http://{self.host}"})
        self.assertEqual(status, 200)
        cookie = resp.getheader("Set-Cookie")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        return {"Cookie": cookie.split(";")[0], "X-CSRF-Token": data["csrf"], "Origin": f"http://{self.host}"}


class HttpSecurityTests(HttpCase):
    def test_host_header_and_session_required(self):
        self.assertEqual(self.req("GET", "/api/status", headers={"Host": "evil.example:4321"})[0], 421)
        self.assertEqual(self.req("GET", "/api/status")[0], 401)
        status, _, resp = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("frame-ancestors 'none'", resp.getheader("Content-Security-Policy"))
        self.assertTrue(self.req("GET", "/app.js")[2].getheader("Content-Type").startswith("text/javascript"))
        self.assertTrue(self.req("GET", "/app.css")[2].getheader("Content-Type").startswith("text/css"))
        self.assertEqual(self.req("GET", "/../server.py")[0], 404)

    def test_brand_assets_public_and_confined(self):
        status, data, _ = self.req("GET", "/api/brand")  # sin sesión: la pantalla de inicio muestra la marca
        self.assertEqual(status, 200)
        self.assertEqual(data["product_name"], "Blue Demon MCP Control Center")
        self.assertNotIn("AZURE", json.dumps(data).upper())  # la identidad no incluye datos de conectores
        status, body, resp = self.req("GET", "/brand/emblem.png")
        self.assertEqual((status, resp.getheader("Content-Type")), (200, "image/png"))
        self.assertTrue(body.startswith(b"\x89PNG"))
        self.assertEqual(self.req("GET", "/favicon.ico")[2].getheader("Content-Type"), "image/png")
        for bad in ("/brand/brand.json", "/brand/../app.py", "/brand/..%5Capp.py", "/brand/", "/brand/nada.png"):
            self.assertEqual(self.req("GET", bad)[0], 404, bad)

    def test_status_reports_connector(self):
        status, data, _ = self.req("GET", "/api/status", headers=self.login())
        self.assertEqual(status, 200)
        self.assertEqual(data["connector"]["id"], "mcp-local-azurebg")
        self.assertEqual([c["id"] for c in data["connectors"]], ["mcp-local-azurebg"])

    def test_login_rejects_bad_token_and_rate_limits(self):
        for _ in range(5):
            self.assertEqual(self.req("POST", "/api/login", {"token": "malo"})[0], 401)
        self.assertEqual(self.req("POST", "/api/login", {"token": "t" * 43})[0], 429)

    def test_mutations_need_csrf_origin_and_json(self):
        h = self.login()
        body = {"name": "SONAR_TOKEN", "value": "nuevo_token_123"}
        self.assertEqual(self.req("POST", "/api/credentials", body, {**h, "X-CSRF-Token": "x"})[0], 403)
        self.assertEqual(self.req("POST", "/api/credentials", body, {**h, "Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.req("POST", "/api/credentials", body, {**h, "Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.req("POST", "/api/credentials", None, {**h, "Content-Type": "text/plain"},
                                  raw=b"name=x")[0], 415)
        self.assertEqual(self.vault.get("SONAR_TOKEN"), ALL_SECRETS["SONAR_TOKEN"])
        status, data, _ = self.req("POST", "/api/credentials", body, h)
        self.assertEqual(status, 200)
        self.assertEqual(self.vault.get("SONAR_TOKEN"), "nuevo_token_123")
        self.assertNotIn("nuevo_token_123", json.dumps(data))

    def test_no_endpoint_returns_secrets(self):
        h = self.login()
        dump = ""
        for path in ("/api/status", "/api/capabilities", "/api/config", "/api/credentials",
                     "/api/logs?source=control_center"):
            status, data, _ = self.req("GET", path, headers=h)
            self.assertEqual(status, 200, path)
            dump += json.dumps(data)
        for secret in ALL_SECRETS.values():
            self.assertNotIn(secret, dump)

    def test_stop_requires_confirmation(self):
        h = self.login()
        self.assertEqual(self.req("POST", "/api/process/chatgpt/stop", {}, h)[0], 409)
        self.assertTrue(self.chat.running)
        self.assertEqual(self.req("POST", "/api/process/chatgpt/stop", {"confirm": True}, h)[0], 200)
        self.assertFalse(self.chat.running)


class HttpApplyTests(HttpCase):
    def change(self, **caps):
        current = self.cc.config()["profiles"]["chatgpt"]["capabilities"]
        return {"profiles": {"chatgpt": {"capabilities": {**current, **caps}}}}

    def test_enabling_write_requires_phrase_and_restart_confirmation(self):
        h = self.login()
        body = self.change(devops_write=True)
        status, data, _ = self.req("POST", "/api/config/validate", body, h)
        self.assertEqual(status, 200)
        self.assertEqual(data["phrases"]["chatgpt"], {"devops_write": "PREPARAR-ESCRITURA-DEVOPS"})
        status, data, _ = self.req("POST", "/api/config/apply", body, h)
        self.assertEqual((status, data["missing"]["chatgpt"]), (400, ["devops_write"]))
        phrases = {"chatgpt": {"devops_write": "PREPARAR-ESCRITURA-DEVOPS"}}
        status, data, _ = self.req("POST", "/api/config/apply", {**body, "phrases": phrases}, h)
        self.assertEqual(status, 409)  # túnel en ejecución: hay que confirmar el reinicio
        self.assertFalse(self.cc.config()["profiles"]["chatgpt"]["capabilities"]["devops_write"])
        status, data, _ = self.req("POST", "/api/config/apply", {**body, "phrases": phrases, "confirm_restart": True}, h)
        self.assertEqual(status, 200)
        self.assertTrue(data["restarted"])
        self.assertTrue(self.cc.config()["profiles"]["chatgpt"]["capabilities"]["devops_write"])
        self.assertIsNotNone(data["backup"])

    def test_failed_restart_restores_previous_configuration(self):
        h = self.login()
        self.chat.fail_start = True
        body = {**self.change(read_file=False), "confirm_restart": True}
        status, data, _ = self.req("POST", "/api/config/apply", body, h)
        self.assertEqual(status, 200)
        self.assertTrue(data["rolled_back"]["ok"])
        self.assertTrue(self.cc.config()["profiles"]["chatgpt"]["capabilities"]["read_file"])
        self.assertEqual([c[0] for c in self.chat.calls], ["restart", "start"])
        logs = self.req("GET", "/api/logs?source=control_center", headers=h)[1]["items"]
        self.assertTrue(any("restaura" in e["message"] for e in logs))

    def test_disabling_does_not_need_phrase_and_claude_writes_mcp_json(self):
        h = self.login()
        claude = self.cc.config()["profiles"]["claude"]["capabilities"]
        body = {"profiles": {"claude": {"capabilities": {**claude, "read_file": False}}}}
        status, data, _ = self.req("POST", "/api/config/apply", body, h)
        self.assertEqual(status, 200)
        self.assertTrue(data["claude"]["mcp_json_updated"])
        env = json.loads(self.mcp_json.read_text(encoding="utf-8"))["mcpServers"]["azurebg-local"]["env"]
        self.assertNotIn("AZDO_ENABLE_READ_FILE", env)
        self.assertFalse(data["restarted"])  # Claude no se reinicia desde el panel

    def test_invalid_change_rejected(self):
        h = self.login()
        self.assertEqual(self.req("POST", "/api/config/apply", {"port": 22}, h)[0], 400)


class AutostartTests(unittest.TestCase):
    def test_retries_only_retryable_errors(self):
        attempts = []

        def start(reason):
            attempts.append(reason)
            err = RuntimeError("sin red")
            err.retryable = len(attempts) < 3
            raise err

        cc = SimpleNamespace(config=lambda: {"autostart": {"chatgpt": True, "retries": 5, "retry_seconds": 10}},
                             chatgpt=SimpleNamespace(start=start))
        with mock.patch.object(app.time, "sleep"):
            app.ControlCenter.autostart(cc)
        self.assertEqual(len(attempts), 3)

    def test_disabled_autostart_starts_nothing(self):
        cc = SimpleNamespace(config=lambda: {"autostart": {"chatgpt": False, "retries": 5, "retry_seconds": 10}},
                             chatgpt=SimpleNamespace(start=lambda r: self.fail("no debe iniciar")))
        app.ControlCenter.autostart(cc)


class ClaudeLauncherTests(unittest.TestCase):
    def test_env_then_vault_then_window(self):
        import claude_launcher as cl
        with mock.patch.object(cl, "ask_pat", return_value="ventana") as ask, \
                mock.patch.object(cl, "stored_pat", return_value="almacen"), \
                mock.patch.object(cl.runpy, "run_path"), mock.patch.object(cl.os, "chdir"), \
                mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AZURE_DEVOPS_PAT", None)
            cl.main()
            self.assertEqual(os.environ["AZURE_DEVOPS_PAT"], "almacen")
            ask.assert_not_called()
        with mock.patch.object(cl, "ask_pat", return_value="ventana"), mock.patch.object(cl, "stored_pat", return_value=None), \
                mock.patch.object(cl.runpy, "run_path"), mock.patch.object(cl.os, "chdir"), \
                mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AZURE_DEVOPS_PAT", None)
            cl.main()
            self.assertEqual(os.environ["AZURE_DEVOPS_PAT"], "ventana")

    def test_stored_pat_failure_is_silent(self):
        import claude_launcher as cl
        with mock.patch("control_center.vault.WindowsVault", side_effect=vaultmod.VaultError("x")):
            self.assertIsNone(cl.stored_pat())


if __name__ == "__main__":
    unittest.main()
