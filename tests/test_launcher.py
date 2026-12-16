"""Pruebas del lanzador start-mcp.ps1 real, sin red ni túnel.

Se copia el script a una carpeta temporal con módulos Python simulados (registran qué variables de credencial
ven, nunca sus valores), un tunnel-client simulado y un perfil sintético. Read-Host se reemplaza por una función
que registra los prompts y responde con valores sintéticos.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CREDENTIAL_VARS = ["CONTROL_PLANE_API_KEY", "AZURE_DEVOPS_PAT", "SONAR_TOKEN", "AZURE_DEVOPS_BOARDS_PAT",
                   "AZURE_DEVOPS_BOARDS_WRITE_PAT", "AZURE_DEVOPS_PIPELINES_PAT", "AZURE_DEVOPS_PIPELINES_RUN_PAT",
                   "AZURE_DEVOPS_PR_WRITE_PAT"]
FLAG_VARS = ["AZDO_ENABLE_BOARDS", "AZDO_ENABLE_BOARDS_WRITE", "AZDO_BOARDS_REAL_WRITES", "AZDO_ENABLE_PIPELINES",
             "AZDO_ENABLE_SONAR", "AZDO_REPOS_MULTI_PROJECT", "AZDO_DEVOPS_REAL_WRITES", "AZDO_ENABLE_WIKI",
             "AZDO_ENABLE_WIKI_WRITE", "AZDO_WIKI_REAL_WRITES", "AZDO_ENABLE_SQL", "SQL_METADATA_USER",
             "SQL_METADATA_PASSWORD"]

FAKE_MODULE = r'''
import json, os, sys
names = %s
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "calls.jsonl"), "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"script": os.path.basename(__file__), "args": sys.argv[1:],
                         "present": sorted(n for n in names if os.environ.get(n))}) + "\n")
print("[OK] modulo simulado")
''' % json.dumps(CREDENTIAL_VARS + FLAG_VARS)

FAKE_TUNNEL = r'''
import json, os, sys
names = %s
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(sorted(n for n in names if os.environ.get(n)), fh)
''' % json.dumps(CREDENTIAL_VARS + FLAG_VARS)

HARNESS = r'''
$ErrorActionPreference = 'Stop'
$global:Prompts = New-Object System.Collections.ArrayList
function global:Read-Host {
    param([string]$Prompt, [switch]$AsSecureString)
    [void]$global:Prompts.Add($Prompt)
    if ($AsSecureString) { return (ConvertTo-SecureString 'synthetic-secret-value-123' -AsPlainText -Force) }
    if ($Prompt -match 'Escriba (\S+) para') { return $Matches[1] }
    if ($Prompt -like 'SQL_METADATA_USER*') { return 'usuario-sintetico' }
    return ''
}
foreach ($pair in (ConvertFrom-Json $env:TEST_PRESET)) { [Environment]::SetEnvironmentVariable($pair, 'synthetic-legacy-1', 'Process') }
$launcherArgs = ConvertFrom-Json $env:TEST_ARGS
$splat = @{ PythonPath = $env:TEST_PYTHON; TunnelClientPath = $env:TEST_TUNNEL; ProfileName = 'perfil-prueba' }
foreach ($name in $launcherArgs) { $splat[$name] = $true }
& (Join-Path $env:TEST_ROOT 'start-mcp.ps1') @splat *> $null
$after = @{}
foreach ($name in (ConvertFrom-Json $env:TEST_VARS)) { $after[$name] = [bool][Environment]::GetEnvironmentVariable($name, 'Process') }
@{ prompts = @($global:Prompts); env_after = $after } | ConvertTo-Json -Compress -Depth 4
'''


@unittest.skipUnless(sys.platform == "win32", "lanzador PowerShell solo en Windows")
class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        shutil.copy(PROJECT_ROOT / "start-mcp.ps1", self.root / "start-mcp.ps1")
        for name in ("azure_devops.py", "azure_boards.py", "azure_boards_write.py", "azure_pipelines.py", "sonar.py",
                     "devops_write.py", "azure_wiki.py", "sql_metadata.py"):
            (self.root / name).write_text(FAKE_MODULE, encoding="utf-8")
        for name in ("server.py", "azure_pull_requests.py", "repo_links.py", "boards_policy.json",
                     "boards_write_policy.json", "devops_policy.json", "sonar_policy.json", "devops_write_policy.json",
                     "repos_policy.json", "wiki_policy.json", "sql_policy.json"):
            (self.root / name).write_text("{}", encoding="utf-8")
        (self.root / "fake_tunnel.py").write_text(FAKE_TUNNEL, encoding="utf-8")
        self.tunnel_env = self.root / "tunnel_env.json"
        (self.root / "fake_tunnel.cmd").write_text(
            f'@"{sys.executable}" "%~dp0fake_tunnel.py" "{self.tunnel_env}"\r\n', encoding="ascii")
        appdata = self.root / "appdata" / "tunnel-client"
        appdata.mkdir(parents=True)
        (appdata / "perfil-prueba.yaml").write_text('control_plane:\n  api_key: "env:CONTROL_PLANE_API_KEY"\n',
                                                    encoding="utf-8")

    def run_launcher(self, switches, preset=()):
        env = {k: v for k, v in os.environ.items() if k not in CREDENTIAL_VARS + FLAG_VARS}
        env.update({"APPDATA": str(self.root / "appdata"), "TEST_ROOT": str(self.root), "TEST_PYTHON": sys.executable,
                    "TEST_TUNNEL": str(self.root / "fake_tunnel.cmd"), "TEST_ARGS": json.dumps(list(switches)),
                    "TEST_PRESET": json.dumps(list(preset)), "TEST_VARS": json.dumps(CREDENTIAL_VARS + FLAG_VARS)})
        completed = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", HARNESS],
                                   capture_output=True, text=True, env=env, timeout=180, cwd=str(self.root))
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout.strip().splitlines()[-1])
        calls_file = self.root / "calls.jsonl"
        calls = [json.loads(l) for l in calls_file.read_text(encoding="utf-8").splitlines()] if calls_file.exists() else []
        tunnel = json.loads(self.tunnel_env.read_text(encoding="utf-8")) if self.tunnel_env.exists() else None
        return result, calls, tunnel

    @staticmethod
    def secret_prompts(prompts):
        return [p for p in prompts if not p.startswith("Escriba ")]

    def test_all_modules_three_credentials_once(self):
        switches = ["EnableReposMultiProject", "EnableBoards", "EnableBoardsWrite", "EnablePipelines",
                    "EnablePullRequests", "EnableSonar"]
        result, calls, tunnel = self.run_launcher(switches)
        secrets = self.secret_prompts(result["prompts"])
        self.assertEqual(len(secrets), 3, secrets)
        self.assertEqual(sum("CONTROL_PLANE_API_KEY" in p for p in secrets), 1)
        self.assertEqual(sum(p.startswith("AZURE_DEVOPS_PAT") for p in secrets), 1)
        self.assertEqual(sum(p.startswith("SONAR_TOKEN") for p in secrets), 1)
        for legacy in ("AZURE_DEVOPS_BOARDS_PAT", "AZURE_DEVOPS_BOARDS_WRITE_PAT", "AZURE_DEVOPS_PIPELINES_PAT"):
            self.assertFalse(any(legacy in p for p in result["prompts"]), legacy)
        # Confirmaciones de funcionalidades sensibles conservadas.
        confirmations = [p for p in result["prompts"] if p.startswith("Escriba ")]
        for token in ("HABILITAR-REPOS-MULTIPROYECTO", "HABILITAR-BOARDS", "HABILITAR-ESCRITURA", "HABILITAR-DEVOPS"):
            self.assertTrue(any(token in p for p in confirmations), token)
        # Cada módulo se validó por separado con el PAT común.
        checked = {c["script"] for c in calls}
        self.assertTrue({"azure_devops.py", "azure_boards.py", "azure_boards_write.py", "azure_pipelines.py",
                         "sonar.py"} <= checked)
        for call in calls:
            if call["script"] != "sonar.py":
                self.assertIn("AZURE_DEVOPS_PAT", call["present"], call)
            self.assertFalse(set(call["present"]) & {"AZURE_DEVOPS_BOARDS_PAT", "AZURE_DEVOPS_BOARDS_WRITE_PAT",
                                                      "AZURE_DEVOPS_PIPELINES_PAT"}, call)
        self.assertIsNotNone(tunnel)
        self.assertTrue({"CONTROL_PLANE_API_KEY", "AZURE_DEVOPS_PAT", "SONAR_TOKEN", "AZDO_ENABLE_BOARDS",
                         "AZDO_REPOS_MULTI_PROJECT"} <= set(tunnel))
        self.assertNotIn("AZDO_DEVOPS_REAL_WRITES", tunnel)
        self.assertFalse(any(result["env_after"].values()), result["env_after"])  # limpieza al finalizar

    def test_no_sonar_token_when_sonar_disabled(self):
        result, calls, tunnel = self.run_launcher(["EnableBoards", "EnablePipelines"])
        secrets = self.secret_prompts(result["prompts"])
        self.assertEqual(len(secrets), 2, secrets)
        self.assertFalse(any("SONAR" in p for p in result["prompts"]))
        self.assertNotIn("SONAR_TOKEN", tunnel)
        self.assertNotIn("sonar.py", {c["script"] for c in calls})

    def test_check_only_single_pat_prompt(self):
        result, calls, tunnel = self.run_launcher(["CheckOnly", "EnableBoards", "EnableBoardsWrite", "EnableSonar"])
        secrets = self.secret_prompts(result["prompts"])
        self.assertEqual([p.split(" ")[0] for p in secrets], ["AZURE_DEVOPS_PAT", "SONAR_TOKEN"])
        self.assertIsNone(tunnel)  # sin túnel
        self.assertFalse(any(result["env_after"].values()))

    def test_wiki_read_and_write_flags(self):
        result, calls, tunnel = self.run_launcher(["EnableWiki", "EnableWikiWrite"])
        self.assertEqual(len(self.secret_prompts(result["prompts"])), 2)  # sin credenciales nuevas
        confirmations = [p for p in result["prompts"] if p.startswith("Escriba ")]
        for token in ("HABILITAR-WIKI ", "HABILITAR-ESCRITURA-WIKI"):
            self.assertTrue(any(token in p for p in confirmations), token)
        wiki_call = next(c for c in calls if c["script"] == "azure_wiki.py")
        self.assertEqual(wiki_call["args"], ["--check-auth", "--write"])
        self.assertIn("AZURE_DEVOPS_PAT", wiki_call["present"])
        self.assertIn(["--test-dialog"], [c["args"] for c in calls if c["script"] == "azure_boards_write.py"])
        self.assertTrue({"AZDO_ENABLE_WIKI", "AZDO_ENABLE_WIKI_WRITE", "AZDO_WIKI_REAL_WRITES"} <= set(tunnel))
        self.assertFalse(any(result["env_after"].values()), result["env_after"])

    def test_sql_metadata_windows_auth_no_extra_secret(self):
        result, calls, tunnel = self.run_launcher(["EnableSqlMetadata"])
        self.assertEqual(len(self.secret_prompts(result["prompts"])), 2)  # tunel + PAT; SQL usa la identidad Windows
        self.assertTrue(any("HABILITAR-SQL" in p for p in result["prompts"]))
        self.assertEqual(next(c for c in calls if c["script"] == "sql_metadata.py")["args"], ["--check"])
        self.assertIn("AZDO_ENABLE_SQL", tunnel)
        self.assertFalse(any(result["env_after"].values()), result["env_after"])

    def test_sql_login_prompts_dedicated_credential(self):
        (self.root / "sql_policy.json").write_text('{"authentication": "sql_login"}', encoding="utf-8")
        result, calls, tunnel = self.run_launcher(["EnableSqlMetadata"])
        prompts = self.secret_prompts(result["prompts"])
        self.assertTrue(any(p.startswith("SQL_METADATA_PASSWORD") for p in prompts))
        self.assertTrue({"SQL_METADATA_USER", "SQL_METADATA_PASSWORD"} <= set(tunnel))
        self.assertFalse(any(result["env_after"].values()), result["env_after"])

    def test_wiki_disabled_by_default(self):
        result, calls, tunnel = self.run_launcher(["EnableBoards"])
        self.assertFalse(any("WIKI" in p for p in result["prompts"]))
        self.assertNotIn("azure_wiki.py", {c["script"] for c in calls})
        self.assertFalse({"AZDO_ENABLE_WIKI", "AZDO_ENABLE_WIKI_WRITE", "AZDO_WIKI_REAL_WRITES"} & set(tunnel))

    def test_legacy_variables_are_ignored_and_removed(self):
        result, calls, tunnel = self.run_launcher(["EnableBoards"], preset=["AZURE_DEVOPS_BOARDS_PAT",
                                                                           "AZURE_DEVOPS_PIPELINES_PAT"])
        boards_call = next(c for c in calls if c["script"] == "azure_boards.py")
        self.assertNotIn("AZURE_DEVOPS_BOARDS_PAT", boards_call["present"])
        self.assertIn("AZURE_DEVOPS_PAT", boards_call["present"])
        self.assertNotIn("AZURE_DEVOPS_BOARDS_PAT", tunnel)
        self.assertFalse(any(result["env_after"].values()))


if __name__ == "__main__":
    unittest.main()
