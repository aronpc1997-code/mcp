"""Cliente REST de solo lectura para Azure DevOps Git (API 7.1).

Reglas de diseño:
- Solo GET sobre un conjunto cerrado de endpoints de Git.
- Organización, proyecto y repositorios fijados por allowlist en este módulo.
- El PAT se lee de AZURE_DEVOPS_PAT y nunca aparece en mensajes de error ni en respuestas.
- Los mensajes de error no incluyen cuerpos de respuesta del servidor.
"""
from __future__ import annotations

import base64
import fnmatch
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Mapping

API_VERSION = "7.1"
BASE_HOST = "dev.azure.com"
ORGANIZATION = "bancoguayaquil"
PROJECT = "TribuFinanciamiento"
# Ampliar esta lista requiere revisión: es el control principal de alcance.
ALLOWED_REPOSITORIES = ("neo-comercial-web-fe",)
DEFAULT_REPOSITORY = "neo-comercial-web-fe"

PAT_ENV = "AZURE_DEVOPS_PAT"
# Variables por módulo de versiones anteriores. Solo se usan si están definidas explícitamente (compatibilidad);
# start-mcp.ps1 ya no las solicita y las elimina al iniciar. La credencial común es AZURE_DEVOPS_PAT.
LEGACY_PAT_ENVS = ("AZURE_DEVOPS_BOARDS_PAT", "AZURE_DEVOPS_BOARDS_WRITE_PAT", "AZURE_DEVOPS_PIPELINES_PAT",
                   "AZURE_DEVOPS_PIPELINES_RUN_PAT", "AZURE_DEVOPS_PR_WRITE_PAT")


def devops_pat(module_env: str | None = None) -> str:
    """Credencial de Azure DevOps para un módulo: variable específica si existe; si no, AZURE_DEVOPS_PAT.

    Reutilizar el PAT no amplía operaciones: cada módulo conserva su registro condicional, políticas,
    validaciones y aprobaciones. Los permisos efectivos los decide Azure DevOps.
    """
    if module_env and module_env != PAT_ENV:
        specific = os.environ.get(module_env, "")
        if specific.strip():
            return specific
    return os.environ.get(PAT_ENV, "")


def devops_pat_source(module_env: str | None = None) -> str | None:
    """Nombre de la variable que aporta la credencial (nunca su valor), o None si no hay credencial."""
    if module_env and module_env != PAT_ENV and os.environ.get(module_env, "").strip():
        return module_env
    return PAT_ENV if os.environ.get(PAT_ENV, "").strip() else None

TIMEOUT_SECONDS = 20.0
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024
MAX_RESULTS = 200
DEFAULT_RESULTS = 50
MAX_DEPTH = 3
MAX_COMMIT_CHANGES = 100
MAX_COMMENT_CHARS = 2000
MAX_RETRY_AFTER_SECONDS = 3600

# Archivos que nunca se devuelven, aunque la herramienta de lectura esté habilitada.
BLOCKED_FILE_PATTERNS = (
    ".env", ".env.*", "*.env",
    "*.pem", "*.key", "*.pfx", "*.p12", "*.jks", "*.keystore", "*.kdbx", "*.cer", "*.crt",
    "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*",
    ".npmrc", ".yarnrc", ".yarnrc.yml", ".pypirc", ".netrc", ".git-credentials",
    "*.publishsettings", "*secret*", "credentials*", "*.tfvars", "*.tfstate",
)

_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,200}$")
_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_.~\-]{1,512}$")
_CONTAINS_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,100}$")
_PATH_FORBIDDEN = set('\\%?#*"<>|:')
_MAX_PATH_LEN = 400

_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\b[a-z2-7]{52}\b"),
)
# Grupo 1 se conserva (nombre de la clave), el valor se redacta.
_SECRET_ASSIGNMENT_PATTERNS = (
    re.compile(r"(?i)((?:AccountKey|SharedAccessKey|SharedAccessSignature|Password|Pwd)\s*=\s*)[^;\"'\s]+"),
    re.compile(
        r"(?i)([\"']?(?:api[_-]?key|apikey|secret|client[_-]?secret|password|passwd|"
        r"access[_-]?token|auth[_-]?token|bearer)[\"']?\s*[:=]\s*[\"']?)[^\"'\s,;]{8,}"
    ),
    re.compile(r"(?i)([a-z][a-z0-9+.\-]*://[^:/\s@]+:)[^@\s/]+(?=@)"),
)
REDACTED = "[REDACTADO]"


class AzureDevOpsError(Exception):
    """Error con mensaje seguro para mostrar al cliente MCP."""

    kind = "error"


class ConfigurationError(AzureDevOpsError):
    kind = "configuration"


class InvalidParameterError(AzureDevOpsError):
    kind = "invalid_parameter"


class AuthenticationError(AzureDevOpsError):
    kind = "authentication"


class AuthorizationError(AzureDevOpsError):
    kind = "authorization"


class NotFoundError(AzureDevOpsError):
    kind = "not_found"


class RateLimitError(AzureDevOpsError):
    kind = "rate_limited"

    def __init__(self, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class UpstreamError(AzureDevOpsError):
    kind = "upstream"


class ResponseTooLargeError(AzureDevOpsError):
    kind = "too_large"


class ContentRejectedError(AzureDevOpsError):
    kind = "content_rejected"


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str] = field(default_factory=dict)  # claves en minúsculas
    body: bytes = b""


# (url, headers, timeout, max_bytes) -> HttpResponse. Debe leer como máximo max_bytes + 1.
Transport = Callable[[str, Mapping[str, str], float, int], HttpResponse]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def urllib_transport(url: str, headers: Mapping[str, str], timeout: float, max_bytes: int) -> HttpResponse:
    """Transporte por defecto: urllib, TLS verificado, sin redirecciones."""
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ConfigurationError("Solo se permite HTTPS.")
    opener = urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context())
    )
    request = urllib.request.Request(url, headers=dict(headers), method="GET")
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as err:
        response = err
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        reason = type(getattr(err, "reason", err)).__name__
        raise UpstreamError(f"No se pudo conectar con Azure DevOps ({reason}).") from None
    try:
        body = response.read(max_bytes + 1) or b""
        response_headers = {k.lower(): v for k, v in response.headers.items()}
        return HttpResponse(status=response.status if hasattr(response, "status") else response.code,
                            headers=response_headers, body=body)
    except (TimeoutError, OSError):
        raise UpstreamError("Tiempo de espera agotado leyendo la respuesta de Azure DevOps.") from None
    finally:
        response.close()


# ------------------------------------------------------- modo multiproyecto

# Opt-in: sin AZDO_REPOS_MULTI_PROJECT=1 el cliente conserva el modo de un solo proyecto y la allowlist fija.
MULTI_PROJECT_ENV = "AZDO_REPOS_MULTI_PROJECT"
REPOS_POLICY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "repos_policy.json")
MAX_REPOSITORIES = 5000
DEFAULT_REPOSITORY_PAGE = 100
MAX_REPOSITORY_PAGE = 500
REPOSITORY_CACHE_SECONDS = 300
_REPO_NAME_FORBIDDEN = set('/\\?#%*:"<>|')


def multi_project_enabled() -> bool:
    return os.environ.get(MULTI_PROJECT_ENV, "") == "1"


class ReposPolicy:
    """Proyectos y repositorios consultables (solo lectura). La denegación prevalece; '*' permite todos.

    Las entradas de repositorio pueden ser 'repo' (cualquier proyecto) o 'proyecto/repo'.
    """

    def __init__(self, allowed_projects: tuple[str, ...], denied_projects: tuple[str, ...] = (),
                 allowed_repositories: tuple[str, ...] = ("*",), denied_repositories: tuple[str, ...] = ()):
        self.allowed_projects = allowed_projects
        self.denied_projects = denied_projects
        self.allowed_repositories = allowed_repositories
        self.denied_repositories = denied_repositories

    @staticmethod
    def _match(entries: tuple[str, ...], project: str, repo: str) -> bool:
        keys = {repo.casefold(), f"{project}/{repo}".casefold()}
        return any(e == "*" or e.casefold() in keys for e in entries)

    def permits(self, project: str, repo: str) -> bool:
        project_key = project.casefold()
        if any(p == "*" or p.casefold() == project_key for p in self.denied_projects):
            return False
        if self._match(self.denied_repositories, project, repo):
            return False
        if not any(p == "*" or p.casefold() == project_key for p in self.allowed_projects):
            return False
        return self._match(self.allowed_repositories, project, repo)

    @classmethod
    def load(cls, path: str | None = None) -> "ReposPolicy":
        try:
            with open(path or REPOS_POLICY_FILE, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            raise ConfigurationError("Política de repositorios ausente o inválida (repos_policy.json).") from None
        if not isinstance(data, dict):
            raise ConfigurationError("Política de repositorios inválida (repos_policy.json).")
        lists = {}
        for key in ("allowed_projects", "denied_projects", "allowed_repositories", "denied_repositories"):
            value = data.get(key, [])
            if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
                raise ConfigurationError(f"repos_policy.json: {key} inválido.")
            lists[key] = tuple(v.strip() for v in value)
        if not lists["allowed_projects"] or not lists["allowed_repositories"]:
            raise ConfigurationError("repos_policy.json: allowed_projects y allowed_repositories no pueden estar vacíos.")
        return cls(**lists)


def _validate_name(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise InvalidParameterError(f"{label} inválido.")
    if any(ord(c) < 32 or ord(c) == 127 for c in value) or any(c in _REPO_NAME_FORBIDDEN for c in value) \
            or value.strip() in (".", ".."):
        raise InvalidParameterError(f"{label} contiene caracteres no permitidos.")
    return value.strip()


# ---------------------------------------------------------------- validación

def validate_repository(repository: str | None) -> str:
    if repository is None or repository == "":
        return DEFAULT_REPOSITORY
    if not isinstance(repository, str):
        raise InvalidParameterError("Repositorio inválido.")
    for allowed in ALLOWED_REPOSITORIES:
        if repository.casefold() == allowed.casefold():
            return allowed
    raise InvalidParameterError("Repositorio no autorizado.")


def validate_branch(branch: str) -> str:
    if not isinstance(branch, str):
        raise InvalidParameterError("Rama inválida.")
    if branch.startswith("refs/heads/"):
        branch = branch[len("refs/heads/"):]
    if (
        not _BRANCH_RE.fullmatch(branch)
        or branch.startswith(("/", "-", "."))
        or branch.endswith(("/", ".lock", "."))
        or ".." in branch
        or "//" in branch
    ):
        raise InvalidParameterError("Nombre de rama inválido.")
    return branch


def validate_commit_id(commit_id: str) -> str:
    if not isinstance(commit_id, str) or not _COMMIT_RE.fullmatch(commit_id):
        raise InvalidParameterError("El identificador de commit debe ser un SHA-1 completo de 40 caracteres hexadecimales.")
    return commit_id.lower()


def validate_path(path: str | None, allow_root: bool = True) -> str:
    if path is None or path == "":
        path = "/"
    if not isinstance(path, str) or len(path) > _MAX_PATH_LEN:
        raise InvalidParameterError("Ruta inválida.")
    if any(ord(c) < 32 or ord(c) == 127 for c in path) or any(c in _PATH_FORBIDDEN for c in path):
        raise InvalidParameterError("La ruta contiene caracteres no permitidos.")
    if not path.startswith("/"):
        path = "/" + path
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    segments = path.split("/")[1:]
    if path != "/" and any(s in ("", ".", "..") for s in segments):
        raise InvalidParameterError("La ruta contiene segmentos no permitidos.")
    if not allow_root and path == "/":
        raise InvalidParameterError("Se requiere la ruta de un archivo.")
    return path


def validate_limit(value: int | None, default: int, maximum: int, name: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > maximum:
        raise InvalidParameterError(f"{name} debe ser un entero entre 1 y {maximum}.")
    return value


def validate_continuation_token(token: str | None) -> str | None:
    if token is None or token == "":
        return None
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        raise InvalidParameterError("Token de continuación inválido.")
    return token


def is_blocked_file(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].casefold()
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in BLOCKED_FILE_PATTERNS)


def redact_secrets(text: str) -> tuple[str, int]:
    """Redacción heurística de secretos. No garantiza detectar todos los casos."""
    count = 0
    for pattern in _SECRET_PATTERNS:
        text, n = pattern.subn(REDACTED, text)
        count += n
    for pattern in _SECRET_ASSIGNMENT_PATTERNS:
        text, n = pattern.subn(lambda m: m.group(1) + REDACTED, text)
        count += n
    return text, count


def decode_text(data: bytes) -> tuple[str, str]:
    """Devuelve (texto, codificación). Rechaza binarios y codificaciones no soportadas."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16"), "utf-16"
        except UnicodeDecodeError:
            raise ContentRejectedError("El archivo no tiene una codificación de texto válida.") from None
    if b"\x00" in data:
        raise ContentRejectedError("El archivo parece binario y no se devuelve.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ContentRejectedError("El archivo no es UTF-8 válido; codificación no soportada.") from None
    return text, "utf-8"


def _strip_heads(ref: str | None) -> str | None:
    if ref and ref.startswith("refs/heads/"):
        return ref[len("refs/heads/"):]
    return ref


def _version_query(version: str | None) -> dict[str, str]:
    if version is None or version == "":
        return {}
    if _COMMIT_RE.fullmatch(version):
        return {"versionDescriptor.version": version.lower(), "versionDescriptor.versionType": "commit"}
    return {"versionDescriptor.version": validate_branch(version), "versionDescriptor.versionType": "branch"}


# ------------------------------------------------------------------- cliente

class AzureDevOpsClient:
    """Cliente de solo lectura. No expone métodos de escritura ni URLs arbitrarias."""

    def __init__(self, pat: str, transport: Transport | None = None, timeout: float = TIMEOUT_SECONDS,
                 policy: ReposPolicy | None = None, clock=time.monotonic):
        if not isinstance(pat, str) or not pat.strip():
            raise ConfigurationError(f"Credencial Azure DevOps no configurada ({PAT_ENV}).")
        if any(c.isspace() for c in pat) or len(pat) > 512:
            raise ConfigurationError("La credencial Azure DevOps tiene un formato inválido.")
        self._auth_header = "Basic " + base64.b64encode((":" + pat).encode("utf-8")).decode("ascii")
        self._transport = transport or urllib_transport
        self._timeout = timeout
        # policy None = modo de un solo proyecto (PROJECT + ALLOWED_REPOSITORIES), comportamiento original.
        self._policy = policy
        self._clock = clock
        self._index: tuple[float, list[dict]] | None = None

    @classmethod
    def from_environment(cls, transport: Transport | None = None) -> "AzureDevOpsClient":
        policy = ReposPolicy.load() if multi_project_enabled() else None
        return cls(os.environ.get(PAT_ENV, ""), transport=transport, policy=policy)

    def __repr__(self) -> str:
        return "AzureDevOpsClient(<credencial oculta>)"

    # -- infraestructura

    @staticmethod
    def _url(segments: tuple[str, ...], query: Mapping[str, str], project: str | None = PROJECT) -> str:
        parts = (ORGANIZATION,) + ((project,) if project else ()) + ("_apis", "git") + segments
        path = "/" + "/".join(urllib.parse.quote(s, safe="") for s in parts)
        params = dict(query)
        params["api-version"] = API_VERSION
        url = urllib.parse.urlunsplit(("https", BASE_HOST, path, urllib.parse.urlencode(params), ""))
        check = urllib.parse.urlsplit(url)
        if check.scheme != "https" or check.hostname != BASE_HOST or check.username or check.port:
            raise ConfigurationError("URL de Azure DevOps inválida.")
        return url

    def _get(self, segments: tuple[str, ...], query: Mapping[str, str] | None = None,
             accept: str = "application/json", max_bytes: int = MAX_RESPONSE_BYTES,
             project: str | None = PROJECT) -> HttpResponse:
        url = self._url(segments, query or {}, project)
        headers = {
            "Authorization": self._auth_header,
            "Accept": accept,
            "User-Agent": "MCP-LOCAL-AZUREBG/0.2 (read-only)",
            "X-TFS-FedAuthRedirect": "Suppress",
        }
        response = self._transport(url, headers, self._timeout, max_bytes)
        self._raise_for_status(response)
        if len(response.body) > max_bytes:
            raise ResponseTooLargeError("La respuesta supera el límite permitido; acote la consulta.")
        return response

    @staticmethod
    def _raise_for_status(response: HttpResponse) -> None:
        status = response.status
        if status == 200:
            content_type = response.headers.get("content-type", "")
            if "text/html" in content_type:
                raise AuthenticationError("Azure DevOps respondió con una página de inicio de sesión; verifique el PAT.")
            return
        if status == 203 or 300 <= status < 400 or status == 401:
            raise AuthenticationError("Autenticación rechazada por Azure DevOps; verifique que el PAT sea válido y no esté vencido.")
        if status == 403:
            raise AuthorizationError("Acceso denegado; el PAT no tiene los permisos que requiere esta integración "
                                     "o el recurso (consulte los alcances mínimos en README.md).")
        if status == 404:
            raise NotFoundError("Recurso no encontrado o sin acceso.")
        if status == 429:
            retry_after = None
            raw = response.headers.get("retry-after", "")
            if raw.isdigit():
                retry_after = min(int(raw), MAX_RETRY_AFTER_SECONDS)
            raise RateLimitError("Azure DevOps limitó las solicitudes; reintente más tarde.", retry_after)
        if 500 <= status < 600:
            raise UpstreamError(f"Azure DevOps no está disponible temporalmente (HTTP {status}).")
        raise UpstreamError(f"Respuesta inesperada de Azure DevOps (HTTP {status}).")

    @staticmethod
    def _json(response: HttpResponse) -> dict:
        try:
            data = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise UpstreamError("Azure DevOps devolvió una respuesta no válida.") from None
        if not isinstance(data, dict):
            raise UpstreamError("Azure DevOps devolvió una respuesta no válida.")
        return data

    # -- resolución de alcance

    def _repository_index(self) -> list[dict]:
        """Repositorios autorizados: los que Azure DevOps devuelve para el PAT, filtrados por la política."""
        if self._index is not None and self._clock() - self._index[0] < REPOSITORY_CACHE_SECONDS:
            return self._index[1]
        if self._policy is None:
            data = self._json(self._get(("repositories",)))
            allowed = {r.casefold() for r in ALLOWED_REPOSITORIES}
            permitted = lambda project, name: name.casefold() in allowed  # noqa: E731
        else:
            # Listado a nivel de organización: incluye el proyecto de cada repositorio (scope vso.code).
            data = self._json(self._get(("repositories",), project=None))
            permitted = self._policy.permits
        index = []
        for r in data.get("value", [])[:MAX_REPOSITORIES]:
            if not isinstance(r, dict) or not isinstance(r.get("name"), str) or not isinstance(r.get("id"), str):
                continue
            project = (r.get("project") or {}).get("name") or (PROJECT if self._policy is None else None)
            if not isinstance(project, str) or not permitted(project, r["name"]):
                continue
            index.append({"name": r["name"], "id": r["id"], "project": project,
                          "project_id": (r.get("project") or {}).get("id"),
                          "default_branch": _strip_heads(r.get("defaultBranch")),
                          "is_disabled": bool(r.get("isDisabled", False))})
        index.sort(key=lambda r: (r["project"].casefold(), r["name"].casefold()))
        self._index = (self._clock(), index)
        return index

    def _target(self, repository: str | None, project: str | None) -> tuple[str, str, str]:
        """(proyecto, segmento de ruta del repositorio, nombre). Mismo error si no existe o no está autorizado."""
        if self._policy is None:
            if project not in (None, "") and (not isinstance(project, str) or project.casefold() != PROJECT.casefold()):
                raise InvalidParameterError("Proyecto no autorizado.")
            repo = validate_repository(repository)
            return PROJECT, repo, repo
        name = DEFAULT_REPOSITORY if repository in (None, "") else _validate_name(repository, "Repositorio")
        project_key = None if project in (None, "") else _validate_name(project, "Proyecto").casefold()
        matches = [r for r in self._repository_index()
                   if name.casefold() in (r["name"].casefold(), r["id"].casefold())
                   and (project_key is None or project_key in (r["project"].casefold(), str(r["project_id"]).casefold()))]
        if not matches:
            raise NotFoundError("Repositorio no encontrado o no autorizado.")
        if len(matches) > 1:
            projects = ", ".join(sorted(r["project"] for r in matches))
            raise InvalidParameterError(f"Hay repositorios con ese nombre en varios proyectos ({projects}); indique project.")
        match = matches[0]
        return match["project"], match["id"], match["name"]

    def _scope(self, project: str) -> dict:
        return {"project": project} if self._policy is not None else {}

    # -- operaciones de lectura

    def verify_access(self) -> dict:
        """Valida autenticación consultando solo metadatos (repositorio por defecto o conteo de repositorios)."""
        if self._policy is not None:
            index = self._repository_index()
            return {"repositories": len(index), "projects": len({r["project"] for r in index})}
        repo = self._json(self._get(("repositories", DEFAULT_REPOSITORY)))
        return {"repository": repo.get("name"), "default_branch": _strip_heads(repo.get("defaultBranch"))}

    def list_repositories(self, project: str | None = None, contains: str | None = None,
                          top: int | None = None, skip: int | None = None) -> dict:
        if self._policy is None and project in (None, "") and contains is None and top is None and skip is None:
            # Contrato original sin cambios.
            repos = [{"name": r["name"], "id": r["id"], "default_branch": r["default_branch"],
                      "is_disabled": r["is_disabled"]} for r in self._repository_index()]
            return {"organization": ORGANIZATION, "project": PROJECT, "repositories": repos}
        if self._policy is None and project not in (None, "") and str(project).casefold() != PROJECT.casefold():
            raise InvalidParameterError("Proyecto no autorizado.")
        top = validate_limit(top, DEFAULT_REPOSITORY_PAGE, MAX_REPOSITORY_PAGE, "top")
        skip = 0 if skip in (None, 0) else validate_limit(skip, 0, MAX_REPOSITORIES, "skip")
        project_key = None if project in (None, "") else _validate_name(project, "Proyecto").casefold()
        needle = None if contains in (None, "") else _validate_name(contains, "Filtro").casefold()
        repos = [r for r in self._repository_index()
                 if (project_key is None or project_key in (r["project"].casefold(), str(r["project_id"]).casefold()))
                 and (needle is None or needle in r["name"].casefold())]
        page = [{"name": r["name"], "id": r["id"], "project": r["project"], "default_branch": r["default_branch"],
                 "is_disabled": r["is_disabled"]} for r in repos[skip:skip + top]]
        return {"organization": ORGANIZATION, "project": project or (None if self._policy else PROJECT),
                "scope": "multi_project" if self._policy is not None else "single_project",
                "repositories": page, "total": len(repos),
                "next_skip": skip + top if skip + top < len(repos) else None}

    def list_branches(self, repository: str | None = None, top: int | None = None,
                      continuation_token: str | None = None, contains: str | None = None,
                      project: str | None = None) -> dict:
        p, repo, name = self._target(repository, project)
        top = validate_limit(top, DEFAULT_RESULTS, MAX_RESULTS, "top")
        token = validate_continuation_token(continuation_token)
        query = {"filter": "heads/", "$top": str(top)}
        if token:
            query["continuationToken"] = token
        if contains:
            if not isinstance(contains, str) or not _CONTAINS_RE.fullmatch(contains):
                raise InvalidParameterError("Filtro de rama inválido.")
            query["filterContains"] = contains
        response = self._get(("repositories", repo, "refs"), query, project=p)
        data = self._json(response)
        branches = [
            {"name": _strip_heads(r.get("name")), "object_id": r.get("objectId")}
            for r in data.get("value", [])[:top]
            if isinstance(r, dict)
        ]
        next_token = response.headers.get("x-ms-continuationtoken") or None
        if next_token and not _TOKEN_RE.fullmatch(next_token):
            next_token = None
        return {"repository": name, **self._scope(p), "branches": branches, "continuation_token": next_token}

    def list_files(self, repository: str | None = None, path: str | None = "/", version: str | None = None,
                   depth: int | None = 1, max_results: int | None = None, project: str | None = None) -> dict:
        p, repo, name = self._target(repository, project)
        scope = validate_path(path)
        depth = validate_limit(depth, 1, MAX_DEPTH, "depth")
        limit = validate_limit(max_results, DEFAULT_RESULTS, MAX_RESULTS, "max_results")
        query = {
            "scopePath": scope,
            "recursionLevel": "OneLevel" if depth == 1 else "Full",
            "$format": "json",
        }
        query.update(_version_query(version))
        data = self._json(self._get(("repositories", repo, "items"), query, project=p))
        base_depth = 0 if scope == "/" else scope.count("/")
        entries = []
        truncated = False
        for item in data.get("value", []):
            if not isinstance(item, dict):
                continue
            item_path = item.get("path")
            if not isinstance(item_path, str) or item_path == scope:
                continue
            if scope != "/" and not item_path.startswith(scope + "/"):
                continue
            if item_path.count("/") - base_depth > depth:
                continue
            if len(entries) >= limit:
                truncated = True
                break
            entries.append({"path": item_path, "type": "folder" if item.get("isFolder") else "file"})
        return {"repository": name, **self._scope(p), "path": scope, "version": version or None, "depth": depth,
                "entries": entries, "truncated": truncated}

    def read_file(self, path: str, repository: str | None = None, version: str | None = None,
                  project: str | None = None) -> dict:
        file_path = validate_path(path, allow_root=False)
        p, repo, name = self._target(repository, project)
        if is_blocked_file(file_path):
            raise ContentRejectedError("El archivo está clasificado como sensible (credenciales/certificados) y no se devuelve.")
        version_query = _version_query(version)
        meta_query = {"path": file_path, "includeContentMetadata": "true", "$format": "json"}
        meta_query.update(version_query)
        meta = self._json(self._get(("repositories", repo, "items"), meta_query, project=p))
        if meta.get("isFolder") or meta.get("gitObjectType") not in (None, "blob"):
            raise ContentRejectedError("La ruta no corresponde a un archivo.")
        content_meta = meta.get("contentMetadata") or {}
        if content_meta.get("isBinary") or content_meta.get("isImage"):
            raise ContentRejectedError("El archivo es binario y no se devuelve.")
        content_query = {"path": file_path, "$format": "octetStream", "download": "false"}
        content_query.update(version_query)
        try:
            response = self._get(("repositories", repo, "items"), content_query,
                                 accept="application/octet-stream", max_bytes=MAX_FILE_BYTES, project=p)
        except ResponseTooLargeError:
            raise ContentRejectedError(f"El archivo supera el límite de {MAX_FILE_BYTES // 1024} KB.") from None
        text, encoding = decode_text(response.body)
        text, redactions = redact_secrets(text)
        return {
            "repository": name,
            **self._scope(p),
            "path": file_path,
            "version": version or None,
            "commit_id": meta.get("commitId"),
            "encoding": encoding,
            "size_bytes": len(response.body),
            "redactions": redactions,
            "content": text,
        }

    def get_commit(self, commit_id: str, repository: str | None = None, max_changes: int | None = None,
                   project: str | None = None) -> dict:
        sha = validate_commit_id(commit_id)
        limit = validate_limit(max_changes, DEFAULT_RESULTS, MAX_COMMIT_CHANGES, "max_changes")
        p, repo, name = self._target(repository, project)
        data = self._json(self._get(("repositories", repo, "commits", sha), {"changeCount": str(limit)}, project=p))
        comment = data.get("comment") or ""
        changes = []
        for change in data.get("changes", [])[:limit]:
            item = change.get("item") if isinstance(change, dict) else None
            if isinstance(item, dict):
                changes.append({"path": item.get("path"), "change_type": change.get("changeType"),
                                "type": "folder" if item.get("isFolder") else "file"})
        # Minimización de datos: no se devuelven nombres ni correos de autores.
        return {
            "repository": name,
            **self._scope(p),
            "commit_id": data.get("commitId"),
            "parents": data.get("parents", []),
            "author_date": (data.get("author") or {}).get("date"),
            "committer_date": (data.get("committer") or {}).get("date"),
            "comment": comment[:MAX_COMMENT_CHARS],
            "comment_truncated": len(comment) > MAX_COMMENT_CHARS,
            "change_counts": data.get("changeCounts"),
            "changes": changes,
        }


def _check_auth_main() -> int:
    """Validación usada por start-mcp.ps1. Solo imprime metadatos, nunca contenido ni credenciales."""
    try:
        result = AzureDevOpsClient.from_environment().verify_access()
    except AzureDevOpsError as err:
        print(f"[ERROR] Validacion Azure DevOps fallida ({err.kind}): {err}", file=sys.stderr)
        return 2
    if "repositories" in result:
        print(f"[OK] Azure DevOps autenticado (multiproyecto). Repositorios autorizados accesibles: "
              f"{result['repositories']} en {result['projects']} proyectos.")
        return 0 if result["repositories"] else 3
    print(f"[OK] Azure DevOps autenticado. Repositorio autorizado accesible: {result['repository']} "
          f"(rama por defecto: {result['default_branch']}).")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--check-auth"]:
        sys.exit(_check_auth_main())
    print("Uso: python azure_devops.py --check-auth", file=sys.stderr)
    sys.exit(64)
