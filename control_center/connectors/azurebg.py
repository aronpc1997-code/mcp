"""Conector MCP-LOCAL-AZUREBG (primera integración).

Describe el servidor existente sin modificarlo: las variables replican exactamente las que define
start-mcp.ps1 para cada opción, y las validaciones previas son los mismos scripts --check-auth.
Este archivo pertenece al entorno de la integración, no a la identidad del producto.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .base import Connector

ROOT = Path(__file__).resolve().parents[2]

CAPABILITIES: list[dict] = [
    {"key": "repos_multi", "switch": "EnableReposMultiProject", "label": "Repos multiproyecto",
     "description": "Consulta todos los repositorios accesibles para el PAT según repos_policy.json.",
     "env": ["AZDO_REPOS_MULTI_PROJECT"], "phrase": "HABILITAR-REPOS-MULTIPROYECTO", "write": False,
     "scopes": ["Code (Read)"], "files": ["repos_policy.json", "repo_links.py"]},
    {"key": "read_file", "switch": "EnableReadFile", "label": "Lectura de archivos",
     "description": "read_file devuelve código fuente de los repositorios autorizados.",
     "env": ["AZDO_ENABLE_READ_FILE"], "phrase": "HABILITAR", "write": False, "scopes": ["Code (Read)"], "files": []},
    {"key": "boards", "switch": "EnableBoards", "label": "Azure Boards (lectura)",
     "description": "Work items, iteraciones y equipos de los proyectos de boards_policy.json.",
     "env": ["AZDO_ENABLE_BOARDS"], "phrase": "HABILITAR-BOARDS", "write": False,
     "scopes": ["Work Items (Read)", "Project and Team (Read)"], "files": ["boards_policy.json", "azure_boards.py"]},
    {"key": "boards_write", "switch": "EnableBoardsWrite", "label": "Azure Boards (escritura)",
     "description": "Crea/actualiza work items en dos etapas; cada operación requiere el diálogo local de aprobación.",
     "env": ["AZDO_ENABLE_BOARDS_WRITE", "AZDO_BOARDS_REAL_WRITES"], "phrase": "HABILITAR-ESCRITURA", "write": True,
     "scopes": ["Work Items (Read & Write)", "Project and Team (Read)"], "approval": True,
     "files": ["boards_write_policy.json", "azure_boards_write.py"]},
    {"key": "pipelines", "switch": "EnablePipelines", "label": "Pipelines (lectura)",
     "description": "Pipelines, ejecuciones y logs (redactados) según devops_policy.json.",
     "env": ["AZDO_ENABLE_PIPELINES"], "phrase": "HABILITAR-DEVOPS", "write": False, "scopes": ["Build (Read)"],
     "files": ["devops_policy.json", "azure_pipelines.py"]},
    {"key": "pull_requests", "switch": "EnablePullRequests", "label": "Pull Requests (lectura)",
     "description": "PR, cambios, estados e hilos de comentarios.",
     "env": ["AZDO_ENABLE_PULL_REQUESTS"], "phrase": "HABILITAR-DEVOPS", "write": False, "scopes": ["Code (Read)"],
     "files": ["azure_pull_requests.py"]},
    {"key": "sonar", "switch": "EnableSonar", "label": "Sonar (lectura)",
     "description": "Resultados de calidad de Sonar según sonar_policy.json.",
     "env": ["AZDO_ENABLE_SONAR"], "phrase": "HABILITAR-DEVOPS", "write": False, "scopes": [],
     "credentials": ["SONAR_TOKEN"], "files": ["sonar_policy.json", "sonar.py"]},
    {"key": "devops_write", "switch": "EnableDevOpsWrite", "label": "Escrituras DevOps (solo preparación)",
     "description": "Registra run_pipeline y PR solo para preparar; la ejecución real permanece deshabilitada.",
     "env": ["AZDO_ENABLE_DEVOPS_WRITE"], "phrase": "PREPARAR-ESCRITURA-DEVOPS", "write": True,
     "scopes": ["Build (Read & execute)", "Code (Read & write)"],
     "files": ["devops_write_policy.json", "devops_write.py"]},
    {"key": "wiki", "switch": "EnableWiki", "label": "Wiki (lectura)",
     "description": "Wikis y páginas autorizadas en wiki_policy.json.",
     "env": ["AZDO_ENABLE_WIKI"], "phrase": "HABILITAR-WIKI", "write": False, "scopes": ["Wiki (Read)"],
     "files": ["wiki_policy.json", "azure_wiki.py"]},
    {"key": "wiki_write", "switch": "EnableWikiWrite", "label": "Wiki (publicación)",
     "description": "Crea/actualiza páginas solo en rutas de wiki_policy.json; cada publicación requiere el diálogo local.",
     "env": ["AZDO_ENABLE_WIKI_WRITE", "AZDO_WIKI_REAL_WRITES"], "phrase": "HABILITAR-ESCRITURA-WIKI", "write": True,
     "scopes": ["Wiki (Read & Write)"], "approval": True,
     "files": ["wiki_policy.json", "azure_wiki.py", "azure_boards_write.py"]},
    {"key": "sql", "switch": "EnableSqlMetadata", "label": "SQL Server (metadatos)",
     "description": "Solo metadatos de catálogo según sql_policy.json. Bloqueado hoy por el certificado TLS del servidor.",
     "env": ["AZDO_ENABLE_SQL"], "phrase": "HABILITAR-SQL", "write": False, "scopes": [],
     "files": ["sql_policy.json", "sql_metadata.py"]},
    {"key": "databases", "switch": "EnableDatabases", "label": "Bases de datos (Blue Demon)",
     "description": "Herramientas db_* sobre los perfiles habilitados en la sección Bases de datos; solo lectura.",
     "env": ["BD_ENABLE_DATABASES"], "phrase": "HABILITAR-BD", "write": False, "scopes": [],
     "files": ["db_connector"]},
]

EFFECTIVE_FIELD = {"repos_multi": ("repos_scope", "multi_project"), "read_file": ("read_file_enabled", True),
                   "boards": ("boards_enabled", True), "boards_write": ("boards_write_enabled", True),
                   "pipelines": ("pipelines_enabled", True), "pull_requests": ("pull_requests_enabled", True),
                   "sonar": ("sonar_enabled", True), "devops_write": ("devops_write_enabled", True),
                   "wiki": ("wiki_enabled", True), "wiki_write": ("wiki_write_enabled", True),
                   "sql": ("sql_enabled", True), "databases": ("databases_enabled", True)}

# Uso actual (comando de arranque de ChatGPT y .mcp.json): punto de partida, sin confirmar.
CURRENT_CHATGPT = ["repos_multi", "read_file", "boards", "boards_write", "pipelines", "pull_requests", "sonar",
                   "wiki", "wiki_write"]
CURRENT_CLAUDE = ["repos_multi", "read_file", "boards", "pipelines", "pull_requests", "wiki", "wiki_write"]

CREDENTIALS = {
    "CONTROL_PLANE_API_KEY": {"env": "CONTROL_PLANE_API_KEY", "label": "Clave del túnel OpenAI",
                              "clients": ["chatgpt"], "required": True},
    "AZURE_DEVOPS_PAT": {"env": "AZURE_DEVOPS_PAT", "label": "PAT de Azure DevOps (compartido)",
                         "clients": ["chatgpt", "claude"], "required": True},
    "CLAUDE_AZURE_DEVOPS_PAT": {"env": "AZURE_DEVOPS_PAT", "label": "PAT exclusivo de Claude (opcional)",
                                "clients": ["claude"], "override_of": "AZURE_DEVOPS_PAT"},
    "SONAR_TOKEN": {"env": "SONAR_TOKEN", "label": "Token de Sonar (solo con Sonar)", "clients": ["chatgpt", "claude"]},
}

PREFLIGHT = [
    (None, ["azure_devops.py", "--check-auth"], {0}),
    ("boards", ["azure_boards.py", "--check-auth"], {0}),
    ("boards_write", ["azure_boards_write.py", "--check-auth"], {0}),
    ("pipelines", ["azure_pipelines.py", "--check-auth"], {0}),
    ("sonar", ["sonar.py", "--check-auth"], {0}),
    ("wiki", ["azure_wiki.py", "--check-auth"], {0}),
    ("sql", ["sql_metadata.py", "--check"], {0, 3}),
    ("devops_write", ["devops_write.py", "--check"], {0}),
]


@dataclass(frozen=True)
class AzureBGConnector(Connector):
    def dependency_warnings(self, caps: list[str]) -> list[str]:
        out = []
        if "boards" in caps and "repos_multi" not in caps:
            out.append("find_work_item_repositories solo se registra con Boards y Repos multiproyecto.")
        if "wiki_write" in caps and "wiki" not in caps:
            out.append("La publicación en Wiki registra también las herramientas de lectura de Wiki.")
        if "sql" in caps:
            out.append("SQL está bloqueado hoy por el certificado TLS del servidor; las herramientas informarán el error.")
        if "databases" in caps:
            out.append("Bases de datos: solo se usan los perfiles habilitados en la sección Bases de datos.")
        if "devops_write" in caps:
            out.append("Escrituras DevOps: solo preparación; la ejecución real no se habilita desde el panel.")
        return out


CONNECTOR = AzureBGConnector(
    id="mcp-local-azurebg",
    display_name="MCP-LOCAL-AZUREBG",
    description="Azure DevOps (Repos, Boards, Pipelines, PR, Wiki), Sonar y metadatos SQL.",
    project_root=ROOT,
    python_exe=ROOT / ".venv" / "Scripts" / "python.exe",
    server_script=ROOT / "server.py",
    credential_namespace="MCP-LOCAL-AZUREBG",  # no cambiar: claude_launcher.py lee estas credenciales
    capabilities=CAPABILITIES,
    effective_field=EFFECTIVE_FIELD,
    default_capabilities={"chatgpt": CURRENT_CHATGPT, "claude": CURRENT_CLAUDE},
    credentials=CREDENTIALS,
    extra_secret_env=("AZURE_DEVOPS_BOARDS_PAT", "AZURE_DEVOPS_BOARDS_WRITE_PAT", "AZURE_DEVOPS_PIPELINES_PAT",
                      "AZURE_DEVOPS_PIPELINES_RUN_PAT", "AZURE_DEVOPS_PR_WRITE_PAT", "SQL_METADATA_USER",
                      "SQL_METADATA_PASSWORD"),
    never_set_env=("AZDO_DEVOPS_REAL_WRITES",),
    preflight=PREFLIGHT,
    auth_check=["azure_devops.py", "--check-auth"],
    tunnel_default={"path": str(Path.home() / "Tools" / "tunnel-client" / "tunnel-client.exe"),
                    "profile": "azurebg-local-stdio"},
    claude_config=ROOT / ".mcp.json",
    claude_server_name="azurebg-local",
    base_scopes=("Code (Read)",),
)
