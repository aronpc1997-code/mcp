"""Escrituras controladas de Azure DevOps: ejecutar pipelines, crear/actualizar/comentar Pull Requests y crear
repositorios Git.

Estado: PREPARADAS, SIN SOLICITUDES REALES. Las solicitudes POST/PATCH requieren AZDO_DEVOPS_REAL_WRITES=1,
que start-mcp.ps1 no define en esta fase. Además:
- Dos etapas (preparar / ejecutar) y aprobación humana en el diálogo local de Windows, reutilizando el
  aprobador y el almacén de azure_boards_write (decisión ligada al hash exacto de cada operación, un solo uso).
- Política propia de fallo cerrado (devops_write_policy.json): operaciones, proyectos, repositorios,
  pipelines, ramas origen/destino y ambientes. Por defecto no permite ninguna operación.
- Nunca: variables (secretas o no), yamlOverride, stagesToSkip, previewRun, completar PR, autocompletar,
  bypass de políticas, borrar ramas, cambiar estado del PR ni modificar políticas.
"""
from __future__ import annotations

import fnmatch
import html
import json
import os
import re
import secrets
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Mapping

import azure_boards_write as abw
import azure_devops as azdo
import devops_http
from azure_boards_write import ApprovalRequiredError, ConflictError, DuplicateError, WriteDisabledError
from azure_devops import AzureDevOpsError, ConfigurationError, InvalidParameterError, UpstreamError

PIPELINES_RUN_PAT_ENV = "AZURE_DEVOPS_PIPELINES_RUN_PAT"   # Build (Read & execute)
PR_WRITE_PAT_ENV = "AZURE_DEVOPS_PR_WRITE_PAT"             # Code (Read & write)
REPO_CREATE_PAT_ENV = "AZURE_DEVOPS_REPO_CREATE_PAT"       # Code (Read, write & manage)
REAL_WRITES_ENV = "AZDO_DEVOPS_REAL_WRITES"
POLICY_FILE = Path(__file__).with_name("devops_write_policy.json")
OPERATIONS = ("run_pipeline", "create_pull_request", "update_pull_request", "add_pull_request_comment",
              "create_repository")
CREDENTIAL_FOR = {"run_pipeline": "pipelines", "create_pull_request": "pull_requests",
                  "update_pull_request": "pull_requests", "add_pull_request_comment": "pull_requests",
                  "create_repository": "repositories"}
CREDENTIAL_ENVS = (("pipelines", PIPELINES_RUN_PAT_ENV), ("pull_requests", PR_WRITE_PAT_ENV),
                   ("repositories", REPO_CREATE_PAT_ENV))
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
DEFAULT_BLOCKED_ENVIRONMENTS = ("prod", "prd", "produccion", "producción", "production", "live")
MAX_TITLE_CHARS = 400
MAX_DESCRIPTION_CHARS = 4000  # límite documentado para la descripción del PR
MAX_COMMENT_CHARS = 4000
MAX_TEMPLATE_PARAMETERS = 10
MAX_EXECUTIONS_PER_PROCESS = 10

_ORG = re.escape(azdo.ORGANIZATION)
_SEG = r"[^/]+"
_WRITE_ROUTES = {
    "POST": (re.compile(rf"^/{_ORG}/{_SEG}/_apis/pipelines/\d+/runs$"),
             re.compile(rf"^/{_ORG}/{_SEG}/_apis/git/repositories/{_SEG}/pullrequests$"),
             re.compile(rf"^/{_ORG}/{_SEG}/_apis/git/repositories/{_SEG}/pullRequests/\d+/threads$"),
             re.compile(rf"^/{_ORG}/{_SEG}/_apis/git/repositories$")),
    "PATCH": (re.compile(rf"^/{_ORG}/{_SEG}/_apis/git/repositories/{_SEG}/pullrequests/\d+$"),
              re.compile(rf"^/{_ORG}/{_SEG}/_apis/git/repositories/{_SEG}$")),
}
# Creación de repositorios: solo nombre y proyecto (sin forks: parentRepository); el PATCH posterior del
# repositorio solo puede fijar la rama por defecto (no renombra, no deshabilita, no cambia otro campo).
_REPO_CREATE_PATH = re.compile(rf"^/{_ORG}/{_SEG}/_apis/git/repositories$")
_REPO_PATCH_PATH = re.compile(rf"^/{_ORG}/{_SEG}/_apis/git/repositories/{_SEG}$")
_REPO_CREATE_KEYS = frozenset({"name", "project"})
_REPO_PATCH_KEYS = frozenset({"defaultBranch"})
_FORBIDDEN_BODY_KEYS = frozenset({
    "variables", "yamlOverride", "stagesToSkip", "previewRun", "autoCompleteSetBy", "completionOptions",
    "mergeOptions", "bypassPolicy", "deleteSourceBranch", "reviewers",
})
# En una actualización de PR tampoco se cambia el estado (completar/abandonar), las ramas ni el borrador.
# (En la creación de hilos, "status" es el estado del hilo y sí está permitido.)
_FORBIDDEN_PATCH_KEYS = frozenset({"status", "targetRefName", "sourceRefName", "isDraft"})


def real_writes_enabled() -> bool:
    return os.environ.get(REAL_WRITES_ENV, "") == "1"


def assert_allowed_write(method: str, url: str, body: Any) -> None:
    path = urllib.parse.urlsplit(url).path
    if not any(r.fullmatch(path) for r in _WRITE_ROUTES.get(method, ())):
        raise ConfigurationError("Operación de escritura no permitida.")
    if method == "POST" and _REPO_CREATE_PATH.fullmatch(path):
        if not isinstance(body, dict) or not body.get("name") or set(body) - _REPO_CREATE_KEYS:
            raise ConfigurationError("La creación de repositorios solo admite nombre y proyecto.")
    if method == "PATCH" and _REPO_PATCH_PATH.fullmatch(path):
        if not isinstance(body, dict) or set(body) != _REPO_PATCH_KEYS:
            raise ConfigurationError("En un repositorio solo se permite fijar la rama por defecto.")
    if isinstance(body, dict):
        forbidden = _FORBIDDEN_BODY_KEYS | (_FORBIDDEN_PATCH_KEYS if method == "PATCH" else frozenset())
        if set(body) & forbidden:
            raise ConfigurationError("El cuerpo contiene campos de escritura prohibidos.")


def devops_write_transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None,
                           timeout: float, max_bytes: int) -> azdo.HttpResponse:
    if method == "GET":
        return devops_http.get_only_transport(method, url, headers, body, timeout, max_bytes)
    if not real_writes_enabled():
        raise WriteDisabledError(f"Escritura real de DevOps deshabilitada ({REAL_WRITES_ENV} no definida).")
    assert_allowed_write(method, url, json.loads(body.decode("utf-8")) if body else None)
    return devops_http.urllib_send(method, url, headers, body, timeout, max_bytes)


# ------------------------------------------------------------------ política

def _str_list(value: Any, label: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigurationError(f"devops_write_policy.json: {label} inválido.")
    return tuple(v.strip() for v in value)


class DevOpsWritePolicy:
    def __init__(self, operations: tuple[str, ...], projects: tuple[str, ...], repositories: tuple[str, ...],
                 pipelines: dict[int, dict], source_patterns: tuple[str, ...], target_branches: tuple[str, ...],
                 blocked_environments: tuple[str, ...], repository_creation: dict | None = None):
        self.operations = operations
        # {"projects": (...), "allowed_names": (...), "required_prefix": str | None,
        #  "allowed_default_branches": (...)}; vacío = no se crea ningún repositorio.
        self.repository_creation = repository_creation or {"projects": (), "allowed_names": (),
                                                            "required_prefix": None, "allowed_default_branches": ()}
        self.projects = projects
        self.repositories = repositories
        self.pipelines = pipelines
        self.source_patterns = source_patterns
        self.target_branches = target_branches
        self.blocked_environments = blocked_environments

    @classmethod
    def load(cls, path: Path | str | None = None) -> "DevOpsWritePolicy":
        try:
            data = json.loads(Path(path or POLICY_FILE).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ConfigurationError("Política de escritura DevOps ausente o inválida (devops_write_policy.json).") from None
        if not isinstance(data, dict):
            raise ConfigurationError("Política de escritura DevOps inválida.")
        operations = _str_list(data.get("allowed_operations"), "allowed_operations")
        if any(o not in OPERATIONS for o in operations):
            raise ConfigurationError("devops_write_policy.json: operación no reconocida.")
        projects = _str_list(data.get("projects"), "projects")
        repositories = _str_list(data.get("repositories"), "repositories")
        if any("*" in v for v in projects + repositories):
            raise ConfigurationError("devops_write_policy.json: no se admiten comodines en proyectos ni repositorios.")
        blocked = _str_list(data.get("blocked_environment_markers"), "blocked_environment_markers")
        blocked = tuple(dict.fromkeys(DEFAULT_BLOCKED_ENVIRONMENTS + blocked))  # los de producción no se pueden quitar
        pipelines: dict[int, dict] = {}
        for entry in data.get("pipelines") or []:
            if (not isinstance(entry, dict) or isinstance(entry.get("id"), bool) or not isinstance(entry.get("id"), int)
                    or not isinstance(entry.get("project"), str) or not isinstance(entry.get("environment"), str)):
                raise ConfigurationError("devops_write_policy.json: cada pipeline requiere id, project y environment.")
            params = entry.get("template_parameters") or {}
            if not isinstance(params, dict) or not all(
                    isinstance(k, str) and isinstance(v, list) and all(isinstance(i, (str, int, bool)) for i in v)
                    for k, v in params.items()):
                raise ConfigurationError("devops_write_policy.json: template_parameters inválidos.")
            pipelines[entry["id"]] = {
                "project": entry["project"], "name": entry.get("name"), "environment": entry["environment"],
                "allowed_branches": _str_list(entry.get("allowed_branches"), "allowed_branches"),
                "template_parameters": params,
            }
        prs = data.get("pull_requests") or {}
        if not isinstance(prs, dict):
            raise ConfigurationError("devops_write_policy.json: pull_requests inválido.")
        return cls(operations, projects, repositories, pipelines,
                   _str_list(prs.get("source_branch_patterns"), "source_branch_patterns"),
                   _str_list(prs.get("target_branches"), "target_branches"), blocked,
                   _repository_creation(data.get("repository_creation")))

    def require(self, operation: str) -> None:
        if operation not in self.operations:
            raise InvalidParameterError(f"La operación {operation} no está habilitada en devops_write_policy.json.")

    def project(self, value: Any) -> str:
        for p in self.projects:
            if isinstance(value, str) and value.casefold() == p.casefold():
                return p
        raise azdo.NotFoundError("Proyecto no autorizado para escritura.")

    def repository(self, value: Any) -> str:
        repo = azdo.validate_repository(value)  # además debe estar en la allowlist de Repos
        if repo.casefold() not in {r.casefold() for r in self.repositories}:
            raise azdo.NotFoundError("Repositorio no autorizado para escritura.")
        return repo

    def is_blocked_environment(self, *names: Any) -> bool:
        text = " ".join(str(n).casefold() for n in names if n)
        return any(re.search(rf"(^|[^a-z]){re.escape(m.casefold())}([^a-z]|$)", text) for m in self.blocked_environments)


def _repository_creation(raw: Any) -> dict:
    """Sección repository_creation de la política. Sin ella (o vacía) no se crea ningún repositorio."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict) or set(raw) - {"projects", "allowed_names", "required_prefix",
                                                "allowed_default_branches"}:
        raise ConfigurationError("devops_write_policy.json: repository_creation inválido.")
    projects = _str_list(raw.get("projects"), "repository_creation.projects")
    names = _str_list(raw.get("allowed_names"), "repository_creation.allowed_names")
    branches = _str_list(raw.get("allowed_default_branches"), "repository_creation.allowed_default_branches")
    if any("*" in v or "?" in v or "[" in v for v in projects + names):
        raise ConfigurationError("devops_write_policy.json: repository_creation no admite comodines.")
    for name in names:
        if not _REPO_NAME_RE.fullmatch(name) or name.endswith(".") or ".." in name:
            raise ConfigurationError("devops_write_policy.json: nombre de repositorio inválido en allowed_names.")
    prefix = raw.get("required_prefix")
    if prefix is not None:
        if not isinstance(prefix, str) or not prefix.strip() or not _REPO_NAME_RE.fullmatch(prefix.strip()):
            raise ConfigurationError("devops_write_policy.json: required_prefix inválido.")
        prefix = prefix.strip()
        if any(not n.casefold().startswith(prefix.casefold()) for n in names):
            raise ConfigurationError("devops_write_policy.json: todos los allowed_names deben usar required_prefix.")
    for b in branches:
        try:
            azdo.validate_branch(b)
        except InvalidParameterError:
            raise ConfigurationError("devops_write_policy.json: rama inválida en allowed_default_branches.") from None
    return {"projects": projects, "allowed_names": names, "required_prefix": prefix,
            "allowed_default_branches": branches}


def _repository_name(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InvalidParameterError("name es obligatorio.")
    name = value.strip()
    if not _REPO_NAME_RE.fullmatch(name) or name.endswith(".") or ".." in name:
        raise InvalidParameterError("Nombre de repositorio inválido (letras, números, '.', '_' y '-'; máx. 64).")
    return name


def _branch(value: Any, label: str) -> str:
    try:
        return azdo.validate_branch(value)
    except InvalidParameterError:
        raise InvalidParameterError(f"{label} inválida.") from None


def _matches(branch: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(branch, p) for p in patterns)


def _text(value: Any, label: str, limit: int, multiline: bool = True) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InvalidParameterError(f"{label} es obligatorio.")
    value = value.strip()
    if len(value) > limit:
        raise InvalidParameterError(f"{label} supera {limit} caracteres.")
    allowed = "\n\t" if multiline else ""
    if any((ord(c) < 32 and c not in allowed) or ord(c) == 127 for c in value):
        raise InvalidParameterError(f"{label} contiene caracteres de control.")
    if "@<" in value:
        raise InvalidParameterError(f"{label} no puede contener menciones (@<...>).")
    return html.escape(value, quote=False)


def default_state_dir() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "MCP-LOCAL-AZUREBG" / "devops-write"


def write_readiness(approver_cls: type = abw.LocalDialogApprover) -> dict:
    reasons = []
    if not any(azdo.devops_pat(env).strip() for _, env in CREDENTIAL_ENVS):
        reasons.append(f"falta {azdo.PAT_ENV}")
    try:
        DevOpsWritePolicy.load()
    except ConfigurationError as err:
        reasons.append(str(err))
    ok, why = approver_cls.available()
    if not ok:
        reasons.append(f"aprobación local no disponible: {why}")
    return {"ready": not reasons, "reasons": reasons, "real_writes": real_writes_enabled(),
            "approval": abw.APPROVAL_MECHANISM}


# ------------------------------------------------------------------- cliente

class DevOpsWriteClient:
    """Prepara y ejecuta (con aprobación) operaciones de pipelines, PR y creación de repositorios.
    Sin borrados, merges, forks ni cambios de configuración de repositorios existentes."""

    def __init__(self, credentials: Mapping[str, str], policy: DevOpsWritePolicy, store: abw.OperationStore,
                 approver: Any, transport: devops_http.Transport | None = None, real_writes: bool | None = None,
                 timeout: float = azdo.TIMEOUT_SECONDS, clock: Callable[[], float] = time.time,
                 approval_wait: float = abw.APPROVAL_WAIT_SECONDS):
        if approver is None:
            raise ConfigurationError("No hay mecanismo de aprobación humana configurado.")
        self._transport = transport or devops_write_transport
        self._headers: dict[str, str] = {}
        self._readers: dict[str, devops_http.DevOpsReadClient] = {}
        for kind, env in CREDENTIAL_ENVS:
            pat = credentials.get(kind)
            if pat:
                self._headers[kind] = devops_http.basic_auth_header(pat, env)
                self._readers[kind] = devops_http.DevOpsReadClient(pat, env, self._transport, timeout)
        if not self._headers:
            raise ConfigurationError("No hay credenciales de escritura ("
                                     + " / ".join(env for _, env in CREDENTIAL_ENVS) + ").")
        self._policy = policy
        self._store = store
        self._approver = approver
        self._allow_writes = real_writes_enabled() if real_writes is None else real_writes
        self._timeout = timeout
        self._clock = clock
        self._approval_wait = approval_wait
        self._executions = 0

    @classmethod
    def from_environment(cls) -> "DevOpsWriteClient":
        readiness = write_readiness()
        if not readiness["ready"]:
            raise ConfigurationError("Escritura DevOps no disponible: " + "; ".join(readiness["reasons"]) + ".")
        return cls({kind: azdo.devops_pat(env) for kind, env in CREDENTIAL_ENVS},
                   DevOpsWritePolicy.load(), abw.OperationStore(default_state_dir()), abw.LocalDialogApprover())

    def __repr__(self) -> str:
        return "DevOpsWriteClient(<credenciales ocultas>)"

    # -- infraestructura

    def _reader(self, tool: str) -> devops_http.DevOpsReadClient:
        kind = CREDENTIAL_FOR[tool]
        if kind not in self._readers:
            raise ConfigurationError(f"Falta la credencial de escritura para {tool}.")
        return self._readers[kind]

    def _write(self, op: abw.Operation) -> dict:
        return self._send_write(op.tool, op.method, op.project, op.segments, op.body, op.api_version,
                                op.content_type)

    def _send_write(self, tool: str, method: str, project: str, segments: tuple[str, ...], body: Any,
                    api_version: str = azdo.API_VERSION, content_type: str = "application/json") -> dict:
        if not self._allow_writes:
            raise WriteDisabledError(f"Escritura real de DevOps deshabilitada ({REAL_WRITES_ENV} no definida).")
        url = devops_http.devops_url(project, segments, {}, api_version)
        assert_allowed_write(method, url, body)
        headers = {"Authorization": self._headers[CREDENTIAL_FOR[tool]], "Accept": "application/json",
                   "Content-Type": content_type, "User-Agent": "MCP-LOCAL-AZUREBG/0.6 (controlled-write)",
                   "X-TFS-FedAuthRedirect": "Suppress"}
        response = self._transport(method, url, headers, json.dumps(body).encode("utf-8"), self._timeout,
                                   azdo.MAX_RESPONSE_BYTES)
        if response.status == 400:
            raise InvalidParameterError("Azure DevOps rechazó la operación (HTTP 400).")
        if response.status in (409, 412):
            raise ConflictError(f"Conflicto (HTTP {response.status}); relea el estado y prepare de nuevo.")
        azdo.AzureDevOpsClient._raise_for_status(response)
        try:
            data = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise UpstreamError("Azure DevOps devolvió una respuesta no válida.") from None
        return data if isinstance(data, dict) else {}

    def _register(self, tool: str, project: str, segments: tuple[str, ...], method: str, body: dict,
                  display: dict, target_id: int | None = None, checks: dict | None = None) -> dict:
        now = self._clock()
        op = abw.Operation(secrets.token_hex(8), tool, project, project, method, segments, azdo.API_VERSION,
                           "application/json", body, target_id, None, checks or {}, display, now,
                           now + abw.OPERATION_TTL_SECONDS)
        existing = self._store.find_equivalent(op)
        if existing is not None:
            op = existing
            reused = True
        else:
            reused = False
            self._store.add(op)
            try:
                self._approver.request(op, lambda ok: self._store.record_decision(op.operation_id, op.sha256, ok))
            except AzureDevOpsError:
                self._store.consume(op)
                raise
            self._store.audit("prepared", op, approver=abw.APPROVAL_MECHANISM)
        return {
            "status": "pending_approval", "operation_id": op.operation_id, "expires_at": abw._utc(op.expires_at),
            "payload_sha256": op.sha256, **op.display,
            "request": {"method": op.method, "body": op.body}, "reused_pending_operation": reused,
            "approval": ("Se abrió un diálogo de aprobación en el equipo del operador. Una confirmación escrita en el "
                         "chat no aprueba la operación."),
            "approval_mechanism": abw.APPROVAL_MECHANISM, "real_write_requests_allowed": self._allow_writes,
        }

    @staticmethod
    def _execute_only(**others: Any) -> None:
        if any(v is not None for v in others.values()):
            raise InvalidParameterError("Para ejecutar envíe solo operation_id; la operación aprobada no se puede modificar.")

    def _load_pr(self, tool: str, repo: str, pr_id: Any) -> dict:
        pid = devops_http.validate_positive_int(pr_id, "pull_request_id")
        pr, _ = self._reader(tool)._get_json(self._policy.project(azdo.PROJECT),
                                             ("git", "repositories", repo, "pullRequests", str(pid)))
        if not isinstance(pr, dict) or pr.get("pullRequestId") != pid:
            raise azdo.NotFoundError("Pull request no encontrado o no autorizado.")
        if pr.get("status") != "active":
            raise ConflictError("Solo se permiten cambios sobre PR activos.")
        target = str(pr.get("targetRefName", "")).removeprefix("refs/heads/")
        if target not in self._policy.target_branches:
            raise InvalidParameterError("La rama destino del PR no está autorizada para escritura.")
        return pr

    # -- run_pipeline

    def run_pipeline(self, project: str | None = None, pipeline_id: int | None = None, branch: str | None = None,
                     template_parameters: dict | None = None, operation_id: str | None = None) -> dict:
        if operation_id is not None:
            self._execute_only(project=project, pipeline_id=pipeline_id, branch=branch,
                               template_parameters=template_parameters)
            return self._execute(operation_id, "run_pipeline")
        self._policy.require("run_pipeline")
        p = self._policy.project(project or azdo.PROJECT)
        pid = devops_http.validate_positive_int(pipeline_id, "pipeline_id")
        rule = self._policy.pipelines.get(pid)
        if rule is None or rule["project"].casefold() != p.casefold():
            raise azdo.NotFoundError("Pipeline no autorizado para ejecución.")
        ref = _branch(branch, "Rama")
        if not _matches(ref, rule["allowed_branches"]):
            raise InvalidParameterError("Rama no autorizada para este pipeline.")
        params = template_parameters or {}
        if not isinstance(params, dict) or len(params) > MAX_TEMPLATE_PARAMETERS:
            raise InvalidParameterError("template_parameters inválidos.")
        for key, value in params.items():
            allowed = rule["template_parameters"].get(key)
            if allowed is None or value not in allowed:
                raise InvalidParameterError(f"Parámetro de plantilla no autorizado: {key}.")
        pipeline, _ = self._reader("run_pipeline")._get_json(p, ("pipelines", str(pid)))
        name = pipeline.get("name") if isinstance(pipeline, dict) else None
        if rule.get("name") and name != rule["name"]:
            raise ConflictError("El nombre del pipeline no coincide con la política.")
        if self._policy.is_blocked_environment(rule["environment"], name, ref):
            raise InvalidParameterError("Pipeline o rama asociados a un ambiente bloqueado (producción).")
        body: dict[str, Any] = {"resources": {"repositories": {"self": {"refName": "refs/heads/" + ref}}}}
        if params:
            body["templateParameters"] = params
        display = {"summary": f"Ejecutar pipeline {name} ({pid}) en {p} sobre {ref}",
                   "changes": [{"pipeline": name, "branch": ref, "environment": rule["environment"],
                                "template_parameters": params}],
                   "validations": ["Pipeline en la política", "Rama permitida", "Ambiente no productivo",
                                   "Sin variables, yamlOverride ni stagesToSkip"],
                   "notes": ["Las aprobaciones y checks de ambientes de Azure DevOps siguen aplicando."],
                   "fields_affected": ["pipeline_run"]}
        return self._register("run_pipeline", p, ("pipelines", str(pid), "runs"), "POST", body, display, target_id=pid)

    # -- pull requests

    def create_pull_request(self, repository: str | None = None, source_branch: str | None = None,
                            target_branch: str | None = None, title: str | None = None,
                            description: str | None = None, is_draft: bool | None = None,
                            operation_id: str | None = None) -> dict:
        if operation_id is not None:
            self._execute_only(repository=repository, source_branch=source_branch, target_branch=target_branch,
                               title=title, description=description, is_draft=is_draft)
            return self._execute(operation_id, "create_pull_request")
        self._policy.require("create_pull_request")
        p = self._policy.project(azdo.PROJECT)
        repo = self._policy.repository(repository)
        source, target = _branch(source_branch, "Rama origen"), _branch(target_branch, "Rama destino")
        if not _matches(source, self._policy.source_patterns):
            raise InvalidParameterError("Rama origen no autorizada.")
        if target not in self._policy.target_branches or source == target:
            raise InvalidParameterError("Rama destino no autorizada.")
        title_text = _text(title, "title", MAX_TITLE_CHARS, multiline=False)
        description_text = _text(description, "description", MAX_DESCRIPTION_CHARS) if description else ""
        reader = self._reader("create_pull_request")
        for ref in (source, target):
            refs, _ = reader._get_json(p, ("git", "repositories", repo, "refs"), {"filter": "heads/" + ref})
            if not any(r.get("name") == "refs/heads/" + ref for r in reader._values(refs)):
                raise azdo.NotFoundError(f"La rama {ref} no existe en el repositorio.")
        self._check_no_open_pr(repo, source, target)
        body = {"sourceRefName": "refs/heads/" + source, "targetRefName": "refs/heads/" + target,
                "title": title_text, "description": description_text, "isDraft": is_draft is not False}
        display = {"summary": f"Crear PR en {repo}: {source} -> {target}" + (" (borrador)" if body["isDraft"] else ""),
                   "changes": [{"title": title_text, "description": description_text[:500]}],
                   "validations": ["Repositorio autorizado", "Ramas existentes y permitidas", "Sin PR activo equivalente"],
                   "notes": ["Sin revisores, autocompletado ni opciones de merge."], "fields_affected": ["pull_request"]}
        return self._register("create_pull_request", p, ("git", "repositories", repo, "pullrequests"), "POST", body,
                              display, checks={"repository": repo, "source": source, "target": target})

    def _check_no_open_pr(self, repo: str, source: str, target: str) -> None:
        reader = self._reader("create_pull_request")
        data, _ = reader._get_json(self._policy.project(azdo.PROJECT), ("git", "repositories", repo, "pullrequests"),
                                   {"searchCriteria.status": "active", "searchCriteria.sourceRefName": "refs/heads/" + source,
                                    "searchCriteria.targetRefName": "refs/heads/" + target, "$top": 5})
        existing = [pr.get("pullRequestId") for pr in reader._values(data)]
        if existing:
            raise DuplicateError(f"Ya existe un PR activo para esas ramas: {', '.join(map(str, existing))}.")

    def update_pull_request(self, pull_request_id: int | None = None, repository: str | None = None,
                            title: str | None = None, description: str | None = None,
                            operation_id: str | None = None) -> dict:
        if operation_id is not None:
            self._execute_only(pull_request_id=pull_request_id, repository=repository, title=title,
                               description=description)
            return self._execute(operation_id, "update_pull_request")
        self._policy.require("update_pull_request")
        repo = self._policy.repository(repository)
        if title is None and description is None:
            raise InvalidParameterError("Indique title o description; no se permiten otros cambios.")
        pr = self._load_pr("update_pull_request", repo, pull_request_id)
        body: dict[str, Any] = {}
        if title is not None:
            body["title"] = _text(title, "title", MAX_TITLE_CHARS, multiline=False)
        if description is not None:
            body["description"] = _text(description, "description", MAX_DESCRIPTION_CHARS)
        pid = pr["pullRequestId"]
        display = {"summary": f"Actualizar PR {pid} en {repo}", "changes": [body],
                   "validations": ["PR activo", "Rama destino permitida", "Solo título/descripción"],
                   "notes": ["No cambia estado, revisores, autocompletado ni opciones de merge."],
                   "fields_affected": sorted(body)}
        return self._register("update_pull_request", azdo.PROJECT, ("git", "repositories", repo, "pullrequests", str(pid)),
                              "PATCH", body, display, target_id=pid, checks={"repository": repo})

    def add_pull_request_comment(self, pull_request_id: int | None = None, text: str | None = None,
                                 repository: str | None = None, operation_id: str | None = None) -> dict:
        if operation_id is not None:
            self._execute_only(pull_request_id=pull_request_id, text=text, repository=repository)
            return self._execute(operation_id, "add_pull_request_comment")
        self._policy.require("add_pull_request_comment")
        repo = self._policy.repository(repository)
        content = _text(text, "text", MAX_COMMENT_CHARS)
        pr = self._load_pr("add_pull_request_comment", repo, pull_request_id)
        pid = pr["pullRequestId"]
        body = {"comments": [{"parentCommentId": 0, "content": content, "commentType": 1}], "status": 1}
        display = {"summary": f"Comentar el PR {pid} en {repo}", "changes": [{"comment": content[:500]}],
                   "validations": ["PR activo", "Rama destino permitida"], "notes": [], "fields_affected": ["thread"]}
        return self._register("add_pull_request_comment", azdo.PROJECT,
                              ("git", "repositories", repo, "pullRequests", str(pid), "threads"), "POST", body, display,
                              target_id=pid, checks={"repository": repo})

    # -- repositorios

    def create_repository(self, name: str | None = None, project: str | None = None,
                          default_branch: str | None = None, operation_id: str | None = None) -> dict:
        if operation_id is not None:
            self._execute_only(name=name, project=project, default_branch=default_branch)
            return self._execute(operation_id, "create_repository")
        self._policy.require("create_repository")
        rule = self._policy.repository_creation
        p = self._policy.project(project or azdo.PROJECT)
        if p.casefold() not in {x.casefold() for x in rule["projects"]}:
            raise azdo.NotFoundError("Proyecto no autorizado para crear repositorios.")
        repo = _repository_name(name)
        prefix = rule["required_prefix"]
        if prefix and not repo.casefold().startswith(prefix.casefold()):
            raise InvalidParameterError(f"El nombre debe comenzar con el prefijo obligatorio '{prefix}'.")
        allowed = {n.casefold(): n for n in rule["allowed_names"]}
        if repo.casefold() not in allowed:
            raise InvalidParameterError("Nombre de repositorio no autorizado: requiere una entrada explícita en "
                                        "repository_creation.allowed_names.")
        repo = allowed[repo.casefold()]
        branch = None
        if default_branch is not None:
            branch = _branch(default_branch, "Rama por defecto")
            if branch not in rule["allowed_default_branches"]:
                raise InvalidParameterError("Rama por defecto no autorizada por la política.")
        if self._policy.is_blocked_environment(repo):
            raise InvalidParameterError("El nombre del repositorio corresponde a un ambiente bloqueado (producción).")
        reader = self._reader("create_repository")
        info, _ = reader._get_json(None, ("projects", p))
        project_id = info.get("id") if isinstance(info, dict) else None
        if not isinstance(project_id, str) or not project_id:
            raise azdo.NotFoundError("Proyecto no encontrado en Azure DevOps.")
        self._check_repository_absent(p, repo)
        body = {"name": repo, "project": {"id": project_id}}
        display = {"summary": f"Crear repositorio Git {repo} en {p}"
                              + (f" (rama por defecto {branch})" if branch else ""),
                   "changes": [{"repository": repo, "project": p, "default_branch": branch}],
                   "validations": ["Operación habilitada en la política", "Proyecto autorizado",
                                   "Nombre en allowed_names" + (" y con prefijo obligatorio" if prefix else ""),
                                   "El repositorio no existe"],
                   "notes": ["Se crea vacío, sin fork ni importación. La rama por defecto se intenta fijar después "
                             "de crearlo; si Azure DevOps la rechaza, se informa sin deshacer la creación."],
                   "fields_affected": ["repository"]}
        return self._register("create_repository", p, ("git", "repositories"), "POST", body, display,
                              checks={"repository": repo, "default_branch": branch})

    def _check_repository_absent(self, project: str, repo: str) -> None:
        try:
            self._reader("create_repository")._get_json(project, ("git", "repositories", repo))
        except azdo.NotFoundError:
            return
        raise DuplicateError(f"Ya existe un repositorio llamado {repo} en {project}.")

    # -- ejecución

    def _execute(self, operation_id: str, tool: str) -> dict:
        previous = self._store.result_for(operation_id)
        if previous is not None:
            if previous.get("tool") != tool:
                raise InvalidParameterError("operation_id no corresponde a esta herramienta.")
            return {**previous, "replayed": True}
        op = self._store.get(operation_id, tool)
        if self._executions >= MAX_EXECUTIONS_PER_PROCESS:
            raise InvalidParameterError("Se alcanzó el límite de ejecuciones de esta sesión.")
        decision = self._store.wait_decision(op, self._approval_wait)
        if decision is None:
            raise ApprovalRequiredError("Aprobación pendiente: el operador debe pulsar Sí en el diálogo local.")
        if decision is False:
            self._store.consume(op)
            raise ApprovalRequiredError("El operador rechazó la operación en el diálogo local.")
        if not self._allow_writes:
            self._store.audit("rejected", op, reason="write_disabled")
            raise WriteDisabledError(f"Escritura real de DevOps deshabilitada ({REAL_WRITES_ENV} no definida).")
        try:
            self._policy.require(tool)
            if tool == "create_pull_request":
                self._check_no_open_pr(op.checks["repository"], op.checks["source"], op.checks["target"])
            elif tool in ("update_pull_request", "add_pull_request_comment"):
                self._load_pr(tool, op.checks["repository"], op.target_id)
            elif tool == "create_repository":
                rule = self._policy.repository_creation
                if (op.project.casefold() not in {x.casefold() for x in rule["projects"]}
                        or op.checks["repository"].casefold() not in {n.casefold() for n in rule["allowed_names"]}):
                    raise InvalidParameterError("La política ya no autoriza este repositorio.")
                self._check_repository_absent(op.project, op.checks["repository"])
            self._executions += 1
            result = self._write(op)
        except AzureDevOpsError as err:
            self._store.audit("failed", op, error_kind=err.kind)
            self._store.consume(op)
            raise
        org, project = azdo.ORGANIZATION, urllib.parse.quote(op.project)
        outcome: dict[str, Any] = {"status": "executed", "operation_id": op.operation_id, "tool": tool}
        if tool == "run_pipeline":
            outcome.update({"run_id": result.get("id"), "state": result.get("state"),
                            "web_url": f"https://{azdo.BASE_HOST}/{org}/{project}/_build/results?buildId={result.get('id')}"})
        elif tool == "create_pull_request":
            outcome.update({"pull_request_id": result.get("pullRequestId"), "pr_status": result.get("status"),
                            "is_draft": result.get("isDraft"),
                            "web_url": f"https://{azdo.BASE_HOST}/{org}/{project}/_git/"
                                       f"{urllib.parse.quote(op.checks['repository'])}/pullrequest/{result.get('pullRequestId')}"})
        elif tool == "create_repository":
            outcome.update(self._repository_outcome(op, result))
        elif tool == "update_pull_request":
            outcome.update({"pull_request_id": op.target_id, "title": result.get("title")})
        else:
            outcome.update({"pull_request_id": op.target_id, "thread_id": result.get("id")})
        self._store.consume(op, outcome)
        self._store.audit("executed", op, result_id=outcome.get("run_id") or outcome.get("pull_request_id")
                          or outcome.get("repository_id"))
        return outcome

    def _repository_outcome(self, op: abw.Operation, result: dict) -> dict:
        """Solo id, nombre y URL web construida localmente (nunca remoteUrl/sshUrl ni credenciales)."""
        repo_id = result.get("id") if isinstance(result.get("id"), str) else None
        name = op.checks["repository"]
        out: dict[str, Any] = {
            "repository_id": repo_id, "name": name, "project": op.project,
            "web_url": f"https://{azdo.BASE_HOST}/{azdo.ORGANIZATION}/{urllib.parse.quote(op.project)}/_git/"
                       f"{urllib.parse.quote(name)}"}
        branch = op.checks.get("default_branch")
        if branch:
            out["default_branch"] = branch
            try:
                if not repo_id:
                    raise UpstreamError("Azure DevOps no devolvió el id del repositorio.")
                self._send_write("create_repository", "PATCH", op.project, ("git", "repositories", repo_id),
                                 {"defaultBranch": "refs/heads/" + branch})
                out["default_branch_applied"] = True
            except AzureDevOpsError as err:
                out["default_branch_applied"] = False
                out["warnings"] = [f"El repositorio se creó, pero no se pudo fijar la rama por defecto "
                                   f"({err.kind}). Puede fijarse al hacer el primer push o desde Azure DevOps."]
        return out


def _check_main() -> int:
    """Validación de arranque sin red: requisitos, política y aprobador local."""
    import sys
    readiness = write_readiness()
    if not readiness["ready"]:
        print("[ERROR] Escrituras DevOps no disponibles: " + "; ".join(readiness["reasons"]), file=sys.stderr)
        return 2
    policy = DevOpsWritePolicy.load()
    print(f"[OK] Escrituras DevOps preparadas. Operaciones habilitadas por politica: "
          f"{', '.join(policy.operations) or 'ninguna'}. Escritura real: "
          f"{'HABILITADA' if readiness['real_writes'] else 'DESHABILITADA'}.")
    return 0


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["--check"]:
        sys.exit(_check_main())
    print("Uso: python devops_write.py --check", file=sys.stderr)
    sys.exit(64)
