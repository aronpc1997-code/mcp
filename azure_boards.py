"""Cliente REST de solo lectura para Azure Boards (Work Item Tracking y Work, API 7.1).

Reglas de diseño:
- GET en general; POST solo hacia endpoints de consulta (WIQL y lote de work items).
- Ningún método crea, actualiza ni elimina work items.
- Los proyectos se resuelven contra los que Azure DevOps autoriza al PAT y contra boards_policy.json.
- WIQL se construye internamente con valores validados; nunca se acepta WIQL del cliente.
- Textos libres: HTML a texto, redacción de datos personales y secretos, truncado.
"""
from __future__ import annotations

import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import base64
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Mapping

import azure_devops as azdo
from azure_devops import (
    AzureDevOpsError,
    ConfigurationError,
    HttpResponse,
    InvalidParameterError,
    NotFoundError,
    UpstreamError,
    validate_limit,
)

BOARDS_PAT_ENV = "AZURE_DEVOPS_BOARDS_PAT"
POLICY_FILE = Path(__file__).with_name("boards_policy.json")

PROJECT_PAGE = 100
MAX_PROJECTS = 1000
TEAM_PAGE = 100
MAX_TEAMS = 500
CACHE_SECONDS = 300
MAX_WIQL_PROJECTS = 100
MAX_ITEMS = 200  # máximo documentado de workitemsbatch
DEFAULT_ITEMS = 50
MAX_SPRINT_IDS = 2000
MAX_HISTORY = 50
DEFAULT_HISTORY = 20
MAX_RELATIONS = 50
MAX_TEXT_CHARS = 8000
MAX_TITLE_CHARS = 300
MAX_HISTORY_VALUE_CHARS = 200
MAX_STATES = 10
MAX_NAME_CHARS = 128

WORK_ITEM_TYPES = ("User Story", "Product Backlog Item", "Requirement", "Issue", "Task", "Bug")
DEFAULT_CLOSED_STATES = ("Closed", "Done", "Removed")
TIMEFRAMES = ("past", "current", "future")

_POST_ENDPOINTS = ("/_apis/wit/wiql", "/_apis/wit/workitemsbatch")

SUMMARY_FIELDS = (
    "System.Id", "System.TeamProject", "System.WorkItemType", "System.Title", "System.State",
    "System.IterationPath", "System.AssignedTo", "System.ChangedDate",
)
TEXT_FIELDS = {
    "description": "System.Description",
    "acceptance_criteria": "Microsoft.VSTS.Common.AcceptanceCriteria",
    "repro_steps": "Microsoft.VSTS.TCM.ReproSteps",
}
DETAIL_FIELDS = {
    "reason": "System.Reason",
    "area_path": "System.AreaPath",
    "tags": "System.Tags",
    "priority": "Microsoft.VSTS.Common.Priority",
    "severity": "Microsoft.VSTS.Common.Severity",
    "story_points": "Microsoft.VSTS.Scheduling.StoryPoints",
    "effort": "Microsoft.VSTS.Scheduling.Effort",
    "remaining_work": "Microsoft.VSTS.Scheduling.RemainingWork",
    "created_date": "System.CreatedDate",
}
# En el historial solo estos campos devuelven valores; del resto, solo el nombre del campo.
HISTORY_VALUE_FIELDS = frozenset({
    "System.State", "System.Reason", "System.WorkItemType", "System.IterationPath", "System.AreaPath",
    "System.AssignedTo", "System.Tags", "Microsoft.VSTS.Common.Priority", "Microsoft.VSTS.Common.Severity",
    "Microsoft.VSTS.Scheduling.StoryPoints", "Microsoft.VSTS.Scheduling.Effort",
    "Microsoft.VSTS.Scheduling.RemainingWork",
})
HISTORY_IGNORED_FIELDS = frozenset({
    "System.Rev", "System.ChangedDate", "System.ChangedBy", "System.AuthorizedDate", "System.AuthorizedAs",
    "System.RevisedDate", "System.Watermark", "System.PersonId",
})

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_STATE_RE = re.compile(r"^[\w \-]{1,40}$")
_WORK_ITEM_URL_RE = re.compile(r"/workItems/(\d+)$", re.I)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# Cédula/RUC/cuentas/teléfonos (10+ dígitos seguidos) y tarjetas en grupos de 4.
_LONG_NUMBER_RE = re.compile(r"(?<![\w\-])\d{10,19}(?![\w\-])")
_CARD_RE = re.compile(r"(?<![\w\-])\d{4}(?:[ \-]\d{4}){2,3}(?:[ \-]\d{1,3})?(?![\w\-])")
PERSONAL_DATA_REDACTED = "[DATO_REDACTADO]"


# ---------------------------------------------------------------- transporte

# (method, url, headers, body, timeout, max_bytes) -> HttpResponse. Debe leer como máximo max_bytes + 1.
BoardsTransport = Callable[[str, str, Mapping[str, str], "bytes | None", float, int], HttpResponse]


def assert_allowed_method(method: str, url: str) -> None:
    path = urllib.parse.urlsplit(url).path
    if method == "GET":
        return
    if method == "POST" and path.endswith(_POST_ENDPOINTS):
        return
    raise ConfigurationError("Operación HTTP no permitida en modo solo lectura.")


def urllib_boards_transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None,
                            timeout: float, max_bytes: int) -> HttpResponse:
    """Transporte por defecto: urllib, TLS verificado, sin redirecciones, métodos restringidos."""
    assert_allowed_method(method, url)
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ConfigurationError("Solo se permite HTTPS.")
    opener = urllib.request.build_opener(
        azdo._NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context())
    )
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as err:
        response = err
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        reason = type(getattr(err, "reason", err)).__name__
        raise UpstreamError(f"No se pudo conectar con Azure DevOps ({reason}).") from None
    try:
        data = response.read(max_bytes + 1) or b""
        return HttpResponse(status=response.status if hasattr(response, "status") else response.code,
                            headers={k.lower(): v for k, v in response.headers.items()}, body=data)
    except (TimeoutError, OSError):
        raise UpstreamError("Tiempo de espera agotado leyendo la respuesta de Azure DevOps.") from None
    finally:
        response.close()


# ------------------------------------------------------------------ política

@dataclass(frozen=True)
class ProjectPolicy:
    """Política explícita de proyectos. La denegación prevalece; '*' en allowed permite todos."""

    allowed: tuple[str, ...]
    denied: tuple[str, ...] = ()

    def permits(self, name: str, project_id: str) -> bool:
        keys = {str(name).casefold(), str(project_id).casefold()}
        denied = {d.casefold() for d in self.denied}
        if "*" in denied or keys & denied:
            return False
        allowed = {a.casefold() for a in self.allowed}
        return "*" in allowed or bool(keys & allowed)

    @classmethod
    def load(cls, path: Path | str = POLICY_FILE) -> "ProjectPolicy":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ConfigurationError("Política de proyectos de Boards ausente o inválida (boards_policy.json).") from None
        if not isinstance(data, dict):
            raise ConfigurationError("Política de proyectos de Boards inválida (boards_policy.json).")
        allowed, denied = data.get("allowed_projects"), data.get("denied_projects", [])
        if (not isinstance(allowed, list) or not isinstance(denied, list)
                or not all(isinstance(v, str) and v.strip() for v in allowed + denied)):
            raise ConfigurationError("Política de proyectos de Boards inválida (boards_policy.json).")
        return cls(tuple(v.strip() for v in allowed), tuple(v.strip() for v in denied))


# ----------------------------------------------------------- textos y datos

class _TextExtractor(HTMLParser):
    _BLOCK = {"p", "div", "br", "li", "tr", "ul", "ol", "table", "h1", "h2", "h3", "h4", "h5", "h6"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag in self._BLOCK:
            self.parts.append("\n- " if tag == "li" else "\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag in self._BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def html_to_text(value: str) -> str:
    parser = _TextExtractor()
    parser.feed(value)
    parser.close()
    lines = [line.strip() for line in "".join(parser.parts).replace("\xa0", " ").splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def redact_personal_data(text: str) -> tuple[str, int]:
    """Redacción heurística de datos personales. No garantiza detectar todos los casos."""
    count = 0
    for pattern in (_EMAIL_RE, _CARD_RE, _LONG_NUMBER_RE):
        text, n = pattern.subn(PERSONAL_DATA_REDACTED, text)
        count += n
    return text, count


class _Redactions:
    def __init__(self) -> None:
        self.count = 0

    def clean(self, value: Any, limit: int) -> tuple[str | None, bool]:
        if not isinstance(value, str):
            return None, False
        text = html_to_text(value) if "<" in value else value
        text, personal = redact_personal_data(text)
        text, secrets = azdo.redact_secrets(text)
        self.count += personal + secrets
        return text[:limit], len(text) > limit


def display_name(value: Any) -> str | None:
    """Minimización: de una identidad solo se devuelve el nombre visible, nunca correo ni ID."""
    if isinstance(value, dict):
        name = value.get("displayName")
    elif isinstance(value, str):
        name = re.sub(r"\s*<[^>]*>\s*$", "", value)
    else:
        return None
    if not isinstance(name, str):
        return None
    return redact_personal_data(name)[0]


def validate_work_item_id(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 2_147_483_647:
        raise InvalidParameterError("El ID de work item debe ser un entero positivo.")
    return value


def validate_name(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_NAME_CHARS:
        raise InvalidParameterError(f"{label} inválido.")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise InvalidParameterError(f"{label} contiene caracteres no permitidos.")
    return value.strip()


def validate_iteration_id(value: Any) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise InvalidParameterError("iteration_id debe ser un GUID.")
    return value.lower()


def validate_types(types: list[str] | None) -> tuple[str, ...]:
    if not types:
        return WORK_ITEM_TYPES
    if not isinstance(types, list) or len(types) > len(WORK_ITEM_TYPES):
        raise InvalidParameterError("Lista de tipos inválida.")
    canonical = {t.casefold(): t for t in WORK_ITEM_TYPES}
    result = []
    for value in types:
        if not isinstance(value, str) or value.casefold() not in canonical:
            raise InvalidParameterError(f"Tipo no permitido. Permitidos: {', '.join(WORK_ITEM_TYPES)}.")
        result.append(canonical[value.casefold()])
    return tuple(dict.fromkeys(result))


def validate_states(states: list[str] | None) -> tuple[str, ...]:
    if not states:
        return ()
    if not isinstance(states, list) or len(states) > MAX_STATES:
        raise InvalidParameterError(f"Se permiten hasta {MAX_STATES} estados.")
    for value in states:
        if not isinstance(value, str) or not _STATE_RE.fullmatch(value):
            raise InvalidParameterError("Estado inválido.")
    return tuple(dict.fromkeys(states))


def wiql_list(values: tuple[str, ...]) -> str:
    # Los valores ya están validados (sin comillas); se escapan igualmente por defensa en profundidad.
    return "(" + ", ".join("'" + v.replace("'", "''") + "'" for v in values) + ")"


# ------------------------------------------------------------------- cliente

class BoardsClient:
    """Cliente de solo lectura de Azure Boards. No expone métodos de escritura ni URLs arbitrarias."""

    def __init__(self, pat: str, policy: ProjectPolicy, transport: BoardsTransport | None = None,
                 timeout: float = azdo.TIMEOUT_SECONDS, clock: Callable[[], float] = time.monotonic):
        if not isinstance(pat, str) or not pat.strip():
            raise ConfigurationError(f"Credencial de Azure Boards no configurada ({azdo.PAT_ENV}).")
        if any(c.isspace() for c in pat) or len(pat) > 512:
            raise ConfigurationError("La credencial de Azure Boards tiene un formato inválido.")
        self._auth_header = "Basic " + base64.b64encode((":" + pat).encode("utf-8")).decode("ascii")
        self._policy = policy
        self._transport = transport or urllib_boards_transport
        self._timeout = timeout
        self._clock = clock
        self._projects: tuple[float, list[dict]] | None = None
        self._teams: dict[str, tuple[float, list[dict]]] = {}
        self.last_retry_after: int | None = None

    @classmethod
    def from_environment(cls, transport: BoardsTransport | None = None) -> "BoardsClient":
        return cls(azdo.devops_pat(BOARDS_PAT_ENV), ProjectPolicy.load(), transport=transport)

    def __repr__(self) -> str:
        return "BoardsClient(<credencial oculta>)"

    # -- infraestructura

    @staticmethod
    def _url(segments: tuple[str, ...], query: Mapping[str, str], project: str | None, team: str | None) -> str:
        parts = (azdo.ORGANIZATION,) + tuple(p for p in (project, team) if p) + ("_apis",) + segments
        path = "/" + "/".join(urllib.parse.quote(s, safe="") for s in parts)
        params = dict(query)
        params["api-version"] = azdo.API_VERSION
        url = urllib.parse.urlunsplit(("https", azdo.BASE_HOST, path, urllib.parse.urlencode(params), ""))
        check = urllib.parse.urlsplit(url)
        if check.scheme != "https" or check.hostname != azdo.BASE_HOST or check.username or check.port:
            raise ConfigurationError("URL de Azure DevOps inválida.")
        return url

    def _request(self, method: str, segments: tuple[str, ...], query: Mapping[str, str] | None = None,
                 body: dict | None = None, project: str | None = None, team: str | None = None) -> dict:
        url = self._url(segments, query or {}, project, team)
        assert_allowed_method(method, url)
        headers = {
            "Authorization": self._auth_header,
            "Accept": "application/json",
            "User-Agent": "MCP-LOCAL-AZUREBG/0.3 (read-only)",
            "X-TFS-FedAuthRedirect": "Suppress",
        }
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body).encode("utf-8")
        response = self._transport(method, url, headers, payload, self._timeout, azdo.MAX_RESPONSE_BYTES)
        if response.status == 400:
            raise InvalidParameterError("Azure DevOps rechazó la consulta (HTTP 400).")
        azdo.AzureDevOpsClient._raise_for_status(response)
        if len(response.body) > azdo.MAX_RESPONSE_BYTES:
            raise azdo.ResponseTooLargeError("La respuesta supera el límite permitido; acote la consulta.")
        # Azure DevOps puede pedir espera con Retry-After incluso en respuestas 200.
        raw = response.headers.get("retry-after", "")
        if raw.isdigit():
            self.last_retry_after = min(int(raw), azdo.MAX_RETRY_AFTER_SECONDS)
        return azdo.AzureDevOpsClient._json(response)

    def _with_throttle(self, result: dict) -> dict:
        if self.last_retry_after:
            result["throttling"] = {"retry_after_seconds": self.last_retry_after}
            self.last_retry_after = None
        return result

    def _fresh(self, entry: tuple[float, list[dict]] | None) -> bool:
        return entry is not None and self._clock() - entry[0] < CACHE_SECONDS

    # -- control de acceso

    def _accessible_projects(self) -> list[dict]:
        """Proyectos que Azure DevOps autoriza a la identidad del PAT."""
        if self._fresh(self._projects):
            return self._projects[1]
        projects: list[dict] = []
        skip = 0
        while len(projects) < MAX_PROJECTS:
            data = self._request("GET", ("projects",), {"$top": str(PROJECT_PAGE), "$skip": str(skip)})
            page = [p for p in data.get("value", [])
                    if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("id"), str)]
            projects.extend(page)
            if len(page) < PROJECT_PAGE:
                break
            skip += PROJECT_PAGE
        projects = projects[:MAX_PROJECTS]
        self._projects = (self._clock(), projects)
        return projects

    def _authorized_projects(self) -> list[dict]:
        return [p for p in self._accessible_projects() if self._policy.permits(p["name"], p["id"])]

    def _resolve_project(self, project: Any) -> dict:
        key = validate_name(project, "Proyecto").casefold()
        for p in self._authorized_projects():
            if key in (p["name"].casefold(), p["id"].casefold()):
                return p
        # Mismo mensaje para inexistente, sin acceso o denegado por política: evita enumeración.
        raise NotFoundError("Proyecto no encontrado o no autorizado.")

    def _project_teams(self, project: dict) -> list[dict]:
        entry = self._teams.get(project["id"])
        if self._fresh(entry):
            return entry[1]
        teams: list[dict] = []
        skip = 0
        while len(teams) < MAX_TEAMS:
            data = self._request("GET", ("projects", project["id"], "teams"),
                                 {"$top": str(TEAM_PAGE), "$skip": str(skip)})
            page = [t for t in data.get("value", [])
                    if isinstance(t, dict) and isinstance(t.get("name"), str) and isinstance(t.get("id"), str)]
            teams.extend(page)
            if len(page) < TEAM_PAGE:
                break
            skip += TEAM_PAGE
        teams = teams[:MAX_TEAMS]
        self._teams[project["id"]] = (self._clock(), teams)
        return teams

    def _resolve_team(self, project: dict, team: Any) -> dict:
        key = validate_name(team, "Equipo").casefold()
        for t in self._project_teams(project):
            if key in (t["name"].casefold(), t["id"].casefold()):
                return t
        raise NotFoundError("Equipo no encontrado o no autorizado.")

    def _authorized_project_names(self) -> set[str]:
        return {p["name"].casefold() for p in self._authorized_projects()}

    def _ensure_item_authorized(self, fields: Mapping[str, Any]) -> None:
        project = fields.get("System.TeamProject")
        if not isinstance(project, str) or project.casefold() not in self._authorized_project_names():
            raise NotFoundError("Work item no encontrado o no autorizado.")

    # -- utilidades de work items

    def _summary(self, item: dict, redactions: _Redactions) -> dict:
        f = item.get("fields") or {}
        title, _ = redactions.clean(f.get("System.Title"), MAX_TITLE_CHARS)
        return {
            "id": item.get("id"),
            "project": f.get("System.TeamProject"),
            "type": f.get("System.WorkItemType"),
            "title": title,
            "state": f.get("System.State"),
            "iteration_path": f.get("System.IterationPath"),
            "assigned_to": display_name(f.get("System.AssignedTo")),
            "changed_date": f.get("System.ChangedDate"),
        }

    def _fetch_summaries(self, ids: list[int], redactions: _Redactions) -> list[dict]:
        if not ids:
            return []
        data = self._request("POST", ("wit", "workitemsbatch"),
                             body={"ids": ids[:MAX_ITEMS], "fields": list(SUMMARY_FIELDS), "errorPolicy": "omit"})
        allowed = self._authorized_project_names()
        by_id = {}
        for item in data.get("value", []):
            if not isinstance(item, dict):
                continue
            project = (item.get("fields") or {}).get("System.TeamProject")
            # Defensa en profundidad: se descartan items de proyectos fuera de la política.
            if isinstance(project, str) and project.casefold() in allowed:
                by_id[item.get("id")] = item
        return [self._summary(by_id[i], redactions) for i in ids if i in by_id]

    # -- operaciones de lectura

    def verify_access(self) -> dict:
        """Valida Project and Team (Read) y Work Items (Read) sin devolver contenido."""
        accessible = self._accessible_projects()
        authorized = self._authorized_projects()
        if authorized:
            names = tuple(p["name"] for p in authorized[:MAX_WIQL_PROJECTS])
            self._request("POST", ("wit", "wiql"), {"$top": "1"}, body={"query": (
                "SELECT [System.Id] FROM WorkItems WHERE [System.AssignedTo] = @Me "
                f"AND [System.TeamProject] IN {wiql_list(names)}")})
        return {"accessible_projects": len(accessible), "authorized_projects": len(authorized),
                "work_items_read": bool(authorized)}

    def list_projects(self, top: int | None = None, skip: int | None = None) -> dict:
        top = validate_limit(top, DEFAULT_ITEMS, MAX_ITEMS, "top")
        skip = 0 if skip in (None, 0) else validate_limit(skip, 0, MAX_PROJECTS, "skip")
        projects = sorted(self._authorized_projects(), key=lambda p: p["name"].casefold())
        page = projects[skip:skip + top]
        return self._with_throttle({
            "organization": azdo.ORGANIZATION,
            "projects": [{"name": p["name"], "id": p["id"], "state": p.get("state"),
                          "visibility": p.get("visibility"), "last_update_time": p.get("lastUpdateTime")}
                         for p in page],
            "total": len(projects),
            "next_skip": skip + top if skip + top < len(projects) else None,
        })

    def list_teams(self, project: str, top: int | None = None, skip: int | None = None) -> dict:
        p = self._resolve_project(project)
        top = validate_limit(top, DEFAULT_ITEMS, MAX_ITEMS, "top")
        skip = 0 if skip in (None, 0) else validate_limit(skip, 0, MAX_TEAMS, "skip")
        teams = sorted(self._project_teams(p), key=lambda t: t["name"].casefold())
        return self._with_throttle({
            "project": p["name"],
            "teams": [{"name": t["name"], "id": t["id"]} for t in teams[skip:skip + top]],
            "total": len(teams),
            "next_skip": skip + top if skip + top < len(teams) else None,
        })

    def list_my_work_items(self, project: str | None = None, states: list[str] | None = None,
                           types: list[str] | None = None, include_closed: bool = False,
                           top: int | None = None, after_id: int | None = None) -> dict:
        top = validate_limit(top, DEFAULT_ITEMS, MAX_ITEMS, "top")
        after = None if after_id in (None, 0) else validate_work_item_id(after_id)
        types_ = validate_types(types)
        states_ = validate_states(states)
        projects = [self._resolve_project(project)] if project else self._authorized_projects()
        if not projects:
            return {"items": [], "count": 0, "next_after_id": None, "projects_searched": 0}
        if len(projects) > MAX_WIQL_PROJECTS:
            raise InvalidParameterError("Demasiados proyectos autorizados; indique el parámetro project.")
        clauses = [
            "[System.AssignedTo] = @Me",
            f"[System.TeamProject] IN {wiql_list(tuple(p['name'] for p in projects))}",
            f"[System.WorkItemType] IN {wiql_list(types_)}",
        ]
        if states_:
            clauses.append(f"[System.State] IN {wiql_list(states_)}")
        elif not include_closed:
            clauses.append(f"[System.State] NOT IN {wiql_list(DEFAULT_CLOSED_STATES)}")
        if after:
            clauses.append(f"[System.Id] > {after}")
        query = "SELECT [System.Id] FROM WorkItems WHERE " + " AND ".join(clauses) + " ORDER BY [System.Id] ASC"
        data = self._request("POST", ("wit", "wiql"), {"$top": str(top + 1)}, body={"query": query})
        ids = [w["id"] for w in data.get("workItems", [])
               if isinstance(w, dict) and isinstance(w.get("id"), int)]
        has_more = len(ids) > top
        ids = ids[:top]
        redactions = _Redactions()
        items = self._fetch_summaries(ids, redactions)
        return self._with_throttle({
            "items": items,
            "count": len(items),
            "next_after_id": ids[-1] if has_more else None,
            "projects_searched": len(projects),
            "redactions": redactions.count,
        })

    def get_work_item(self, work_item_id: int) -> dict:
        wid = validate_work_item_id(work_item_id)
        data = self._request("GET", ("wit", "workitems", str(wid)), {"$expand": "relations"})
        fields = data.get("fields") or {}
        self._ensure_item_authorized(fields)
        redactions = _Redactions()
        result = self._summary(data, redactions)
        result["rev"] = data.get("rev")
        for key, name in DETAIL_FIELDS.items():
            value = fields.get(name)
            result[key] = redactions.clean(value, MAX_TITLE_CHARS)[0] if isinstance(value, str) else value
        truncated = []
        for key, name in TEXT_FIELDS.items():
            text, cut = redactions.clean(fields.get(name), MAX_TEXT_CHARS)
            result[key] = text
            if cut:
                truncated.append(key)
        links, other = [], {}
        for relation in data.get("relations") or []:
            if not isinstance(relation, dict):
                continue
            match = _WORK_ITEM_URL_RE.search(str(relation.get("url", "")))
            if match and len(links) < MAX_RELATIONS:
                attributes = relation.get("attributes") or {}
                links.append({"type": attributes.get("name") or relation.get("rel"),
                              "work_item_id": int(match.group(1))})
            elif not match:
                rel = str(relation.get("rel", "Other"))
                other[rel] = other.get(rel, 0) + 1
        result.update({"relations": links, "other_links": other, "truncated_fields": truncated,
                       "redactions": redactions.count})
        return self._with_throttle(result)

    def list_iterations(self, project: str, team: str | None = None, timeframe: str | None = None) -> dict:
        p = self._resolve_project(project)
        t = self._resolve_team(p, team) if team else None
        if timeframe is not None and timeframe not in TIMEFRAMES:
            raise InvalidParameterError("timeframe debe ser past, current o future.")
        # La documentación indica que $timeframe solo admite "current"; el resto se filtra localmente.
        query = {"$timeframe": "current"} if timeframe == "current" else {}
        data = self._request("GET", ("work", "teamsettings", "iterations"), query,
                             project=p["id"], team=t["id"] if t else None)
        raw = data.get("value", data.get("values", []))
        iterations = []
        for it in raw if isinstance(raw, list) else []:
            if not isinstance(it, dict):
                continue
            attrs = it.get("attributes") or {}
            frame = attrs.get("timeFrame")
            if timeframe and str(frame).casefold() != timeframe:
                continue
            iterations.append({"id": it.get("id"), "name": it.get("name"), "path": it.get("path"),
                               "start_date": attrs.get("startDate"), "finish_date": attrs.get("finishDate"),
                               "timeframe": frame})
        return self._with_throttle({
            "project": p["name"], "team": t["name"] if t else None,
            "iterations": iterations[:MAX_ITEMS], "truncated": len(iterations) > MAX_ITEMS,
        })

    def list_sprint_work_items(self, project: str, iteration_id: str, team: str | None = None,
                               top: int | None = None, skip: int | None = None) -> dict:
        p = self._resolve_project(project)
        t = self._resolve_team(p, team) if team else None
        iteration = validate_iteration_id(iteration_id)
        top = validate_limit(top, DEFAULT_ITEMS, MAX_ITEMS, "top")
        skip = 0 if skip in (None, 0) else validate_limit(skip, 0, MAX_SPRINT_IDS, "skip")
        data = self._request("GET", ("work", "teamsettings", "iterations", iteration, "workitems"),
                             project=p["id"], team=t["id"] if t else None)
        ids: list[int] = []
        for relation in data.get("workItemRelations", []):
            target = relation.get("target") if isinstance(relation, dict) else None
            wid = target.get("id") if isinstance(target, dict) else None
            if isinstance(wid, int) and wid not in ids:
                ids.append(wid)
            if len(ids) >= MAX_SPRINT_IDS:
                break
        redactions = _Redactions()
        items = self._fetch_summaries(ids[skip:skip + top], redactions)
        return self._with_throttle({
            "project": p["name"], "team": t["name"] if t else None, "iteration_id": iteration,
            "items": items, "total": len(ids),
            "next_skip": skip + top if skip + top < len(ids) else None,
            "redactions": redactions.count,
        })

    def get_work_item_history(self, work_item_id: int, top: int | None = None, skip: int | None = None) -> dict:
        wid = validate_work_item_id(work_item_id)
        top = validate_limit(top, DEFAULT_HISTORY, MAX_HISTORY, "top")
        skip = 0 if skip in (None, 0) else validate_limit(skip, 0, 100_000, "skip")
        meta = self._request("GET", ("wit", "workitems", str(wid)), {"fields": "System.TeamProject"})
        self._ensure_item_authorized(meta.get("fields") or {})
        data = self._request("GET", ("wit", "workItems", str(wid), "updates"), {"$top": str(top), "$skip": str(skip)})
        redactions = _Redactions()
        updates = []
        raw = data.get("value", [])
        for update in raw[:top]:
            if not isinstance(update, dict):
                continue
            fields = update.get("fields") or {}
            changes, other = [], []
            for name, change in fields.items():
                if name in HISTORY_IGNORED_FIELDS:
                    continue
                if name in HISTORY_VALUE_FIELDS and isinstance(change, dict):
                    changes.append({"field": name,
                                    "old": self._history_value(change.get("oldValue"), redactions),
                                    "new": self._history_value(change.get("newValue"), redactions)})
                else:
                    other.append(name)
            relations = update.get("relations") or {}
            changed = fields.get("System.ChangedDate")
            updates.append({
                "rev": update.get("rev"),
                "date": changed.get("newValue") if isinstance(changed, dict) else update.get("revisedDate"),
                "changed_by": display_name(update.get("revisedBy")),
                "changes": changes,
                "other_fields_changed": sorted(other),
                "relations_added": len(relations.get("added") or []),
                "relations_removed": len(relations.get("removed") or []),
            })
        return self._with_throttle({
            "work_item_id": wid, "updates": updates,
            "next_skip": skip + top if len(raw) >= top else None,
            "redactions": redactions.count,
        })

    @staticmethod
    def _history_value(value: Any, redactions: _Redactions) -> Any:
        if isinstance(value, dict):
            return display_name(value)
        if isinstance(value, str):
            return redactions.clean(value, MAX_HISTORY_VALUE_CHARS)[0]
        if isinstance(value, (int, float, bool)) or value is None:
            return value
        return None


def _check_auth_main() -> int:
    """Validación usada por start-mcp.ps1. Solo imprime conteos, nunca nombres, contenido ni credenciales."""
    try:
        result = BoardsClient.from_environment().verify_access()
    except AzureDevOpsError as err:
        print(f"[ERROR] Validacion Azure Boards fallida ({err.kind}): {err}", file=sys.stderr)
        return 2
    print(f"[OK] Azure Boards autenticado. Proyectos accesibles: {result['accessible_projects']}; "
          f"permitidos por politica: {result['authorized_projects']}; "
          f"Work Items (Read): {'OK' if result['work_items_read'] else 'sin proyectos permitidos'}.")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--check-auth"]:
        sys.exit(_check_auth_main())
    print("Uso: python azure_boards.py --check-auth", file=sys.stderr)
    sys.exit(64)
