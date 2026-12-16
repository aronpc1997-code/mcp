"""Cliente de escritura controlada para Azure Boards (API 7.1). Deshabilitado por defecto.

Reglas de diseño:
- Flujo en dos etapas: preparar (valida y muestra el cambio exacto, sin persistir) y ejecutar
  (aplica solo la operación preparada, identificada por operation_id).
- La ejecución exige una aprobación humana verificable por el servidor: un diálogo nativo de Windows
  que abre este mismo proceso en el escritorio del operador. Solo el clic en "Sí" registra la aprobación,
  en memoria y ligada al hash del payload. El modelo no puede producirla con texto, IDs ni booleanos.
- La confirmación de ChatGPT es una capa adicional, pero no es verificable por el servidor.
- Las solicitudes POST/PATCH reales requieren AZDO_BOARDS_REAL_WRITES=1, PAT de escritura, política
  válida y aprobador local disponible; si falta algo, las herramientas no se registran.
- Nunca se acepta JSON Patch, URLs ni nombres de campo arbitrarios; nunca bypassRules ni suppressNotifications;
  sin borrado; una operación por llamada.
"""
from __future__ import annotations

import hashlib
import threading
import html
import json
import os
import re
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

import azure_boards as boards
import azure_devops as azdo
from azure_devops import (
    AzureDevOpsError,
    ConfigurationError,
    HttpResponse,
    InvalidParameterError,
    NotFoundError,
    UpstreamError,
)

# Solicitudes reales de escritura: deshabilitadas salvo que start-mcp.ps1 (-EnableBoardsWrite) defina
# AZDO_BOARDS_REAL_WRITES=1. Aun así, cada operación requiere aprobación humana en el diálogo local.
REAL_WRITES_ENV = "AZDO_BOARDS_REAL_WRITES"

WRITE_PAT_ENV = "AZURE_DEVOPS_BOARDS_WRITE_PAT"
STATE_DIR_ENV = "AZDO_BOARDS_WRITE_STATE_DIR"
WRITE_POLICY_FILE = Path(__file__).with_name("boards_write_policy.json")
COMMENTS_API_VERSION = "7.1-preview.4"  # según documentación oficial; API en preview

APPROVAL_MECHANISM = "local_windows_dialog"
APPROVAL_WAIT_SECONDS = 45
OPERATION_TTL_SECONDS = 900
MAX_EXECUTIONS_PER_PROCESS = 20
MAX_TITLE_CHARS = 255
MAX_LONG_TEXT_CHARS = 8000
MAX_CRITERIA = 20
MAX_CRITERION_CHARS = 500
MAX_COMMENT_CHARS = 4000
MAX_PATH_CHARS = 256
MAX_TAGS_CHARS = 400
MAX_CHANGES = 10
MAX_HOURS = 1000

PARENT_REL = "System.LinkTypes.Hierarchy-Reverse"
CHILD_REL = "System.LinkTypes.Hierarchy-Forward"
RELATED_REL = "System.LinkTypes.Related"
# link_type describe qué es target_id respecto de source_id.
LINK_TYPES = {"parent": PARENT_REL, "child": CHILD_REL, "related": RELATED_REL}
PARENT_TYPES = ("User Story", "Product Backlog Item", "Requirement", "Issue", "Bug", "Feature",
                "Spike")  # Spike: tipo personalizado de TribuFinanciamiento (solo si la política lo lista)
WRITE_OPERATIONS = ("create_work_item", "update_work_item", "add_work_item_comment", "link_work_items")

TITLE_FIELD = "System.Title"
DESCRIPTION_FIELD = "System.Description"
CRITERIA_FIELD = "Microsoft.VSTS.Common.AcceptanceCriteria"
# Campos actualizables (nombre amigable -> referencia). Es un control de seguridad: no es configurable.
UPDATABLE_FIELDS = {
    "title": TITLE_FIELD,
    "description": DESCRIPTION_FIELD,
    "acceptance_criteria": CRITERIA_FIELD,
    "state": "System.State",
    "iteration_path": "System.IterationPath",
    "area_path": "System.AreaPath",
    "assigned_to": "System.AssignedTo",
    "priority": "Microsoft.VSTS.Common.Priority",
    "remaining_work": "Microsoft.VSTS.Scheduling.RemainingWork",
    "original_estimate": "Microsoft.VSTS.Scheduling.OriginalEstimate",
    "completed_work": "Microsoft.VSTS.Scheduling.CompletedWork",
    "story_points": "Microsoft.VSTS.Scheduling.StoryPoints",
    "tags": "System.Tags",
}
# Campos que Azure DevOps completa o tienen valor por defecto: no cuentan como obligatorios faltantes.
SYSTEM_MANAGED_FIELDS = frozenset({
    "System.Id", "System.Rev", "System.State", "System.Reason", "System.AreaPath", "System.IterationPath",
    "System.WorkItemType", "System.TeamProject", "System.CreatedBy", "System.CreatedDate", "System.ChangedBy",
    "System.ChangedDate", "System.AuthorizedAs", "System.AuthorizedDate", "System.RevisedDate",
    "System.Watermark", "System.NodeName", "System.AreaId", "System.IterationId", "System.PersonId",
    "System.BoardColumn", "System.BoardColumnDone", "System.BoardLane",
})

_OPERATION_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_ORG = re.escape(azdo.ORGANIZATION)
_CREATE_PATH_RE = re.compile(rf"^/{_ORG}/[^/]+/_apis/wit/workitems/%24[^/]+$")
_UPDATE_PATH_RE = re.compile(rf"^/{_ORG}/[^/]+/_apis/wit/workitems/\d+$")
_COMMENT_PATH_RE = re.compile(rf"^/{_ORG}/[^/]+/_apis/wit/workItems/\d+/comments$")
_FORBIDDEN_QUERY = frozenset({"bypassrules", "suppressnotifications"})
_PATH_FORBIDDEN = set('/%?#*"<>|:')


class WriteDisabledError(AzureDevOpsError):
    kind = "write_disabled"


class ApprovalRequiredError(AzureDevOpsError):
    kind = "approval_required"


class ConflictError(AzureDevOpsError):
    kind = "conflict"


class DuplicateError(AzureDevOpsError):
    kind = "duplicate"


def real_writes_enabled() -> bool:
    return os.environ.get(REAL_WRITES_ENV, "") == "1"


# ---------------------------------------------------------------- transporte

def assert_allowed_write(method: str, url: str) -> None:
    """Solo crear work item, actualizar work item y agregar comentario. Nunca bypassRules/suppressNotifications."""
    parts = urllib.parse.urlsplit(url)
    keys = {k.casefold() for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)}
    if keys & _FORBIDDEN_QUERY:
        raise ConfigurationError("Parámetro de escritura prohibido.")
    path = parts.path
    if method == "POST" and (_CREATE_PATH_RE.fullmatch(path) or _COMMENT_PATH_RE.fullmatch(path)):
        return
    if method == "PATCH" and _UPDATE_PATH_RE.fullmatch(path):
        return
    raise ConfigurationError("Operación de escritura no permitida.")


def urllib_write_transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None,
                           timeout: float, max_bytes: int) -> HttpResponse:
    """Transporte por defecto. Las lecturas se delegan; las escrituras exigen AZDO_BOARDS_REAL_WRITES=1."""
    if method == "GET" or (method == "POST" and url.split("?")[0].endswith(("/_apis/wit/wiql", "/_apis/wit/workitemsbatch"))):
        return boards.urllib_boards_transport(method, url, headers, body, timeout, max_bytes)
    if not real_writes_enabled():
        raise WriteDisabledError(f"Escritura real deshabilitada ({REAL_WRITES_ENV} no definida).")
    assert_allowed_write(method, url)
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
class WritePolicy:
    projects: boards.ProjectPolicy
    create_types: tuple[str, ...] = ("Task",)
    assignable_identities: tuple[str, ...] = ()
    operations: tuple[str, ...] = ("create_work_item", "link_work_items")
    parent_types: tuple[str, ...] = ("User Story",)
    link_types: tuple[str, ...] = ("parent",)

    def require_operation(self, tool: str) -> None:
        if tool not in self.operations:
            raise InvalidParameterError(f"La operación {tool} no está habilitada en boards_write_policy.json.")

    @classmethod
    def load(cls, path: Path | str | None = None) -> "WritePolicy":
        try:
            data = json.loads(Path(path or WRITE_POLICY_FILE).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ConfigurationError("Política de escritura ausente o inválida (boards_write_policy.json).") from None
        if not isinstance(data, dict):
            raise ConfigurationError("Política de escritura inválida (boards_write_policy.json).")
        keys = ("allowed_projects", "denied_projects", "allowed_create_types", "assignable_identities",
                "allowed_operations", "allowed_parent_types", "allowed_link_types")
        lists = {k: data.get(k, []) for k in keys}
        if not all(isinstance(v, list) and all(isinstance(i, str) and i.strip() for i in v) for v in lists.values()):
            raise ConfigurationError("Política de escritura inválida (boards_write_policy.json).")
        if not lists["allowed_projects"] or any("*" in v for v in lists["allowed_projects"]):
            raise ConfigurationError("La política de escritura debe listar proyectos explícitos (no se admiten comodines).")

        def canonical_list(values: list[str], allowed: tuple[str, ...], default: tuple[str, ...], label: str):
            index = {a.casefold(): a for a in allowed}
            result = []
            for v in values or default:
                if v.casefold() not in index:
                    raise ConfigurationError(f"Valor no reconocido en {label} (boards_write_policy.json).")
                result.append(index[v.casefold()])
            return tuple(dict.fromkeys(result))

        return cls(
            projects=boards.ProjectPolicy(tuple(v.strip() for v in lists["allowed_projects"]),
                                          tuple(v.strip() for v in lists["denied_projects"])),
            create_types=canonical_list(lists["allowed_create_types"], boards.WORK_ITEM_TYPES, ("Task",),
                                        "allowed_create_types"),
            assignable_identities=tuple(v.strip() for v in lists["assignable_identities"]),
            operations=canonical_list(lists["allowed_operations"], WRITE_OPERATIONS,
                                      ("create_work_item", "link_work_items"), "allowed_operations"),
            parent_types=canonical_list(lists["allowed_parent_types"], PARENT_TYPES, ("User Story",),
                                        "allowed_parent_types"),
            link_types=canonical_list(lists["allowed_link_types"], tuple(LINK_TYPES), ("parent",),
                                      "allowed_link_types"),
        )


# ------------------------------------------------- operaciones y aprobación

@dataclass
class Operation:
    operation_id: str
    tool: str
    project: str
    project_id: str
    method: str
    segments: tuple[str, ...]
    api_version: str
    content_type: str
    body: Any
    target_id: int | None
    expected_rev: int | None
    checks: dict
    display: dict
    created_at: float
    expires_at: float

    def canonical(self) -> dict:
        return {
            "operation_id": self.operation_id, "tool": self.tool, "project": self.project,
            "project_id": self.project_id, "method": self.method, "segments": list(self.segments),
            "api_version": self.api_version, "content_type": self.content_type, "body": self.body,
            "target_id": self.target_id, "expected_rev": self.expected_rev, "checks": self.checks,
            "created_at": self.created_at, "expires_at": self.expires_at,
        }

    @property
    def sha256(self) -> str:
        return canonical_sha256(self.canonical())


def canonical_sha256(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def default_state_dir() -> Path:
    override = os.environ.get(STATE_DIR_ENV)
    if override:
        return Path(override)
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "MCP-LOCAL-AZUREBG" / "boards-write"


def _utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def content_sha256(op: "Operation") -> str:
    """Huella del contenido (sin ID ni tiempos) para detectar preparaciones equivalentes."""
    data = op.canonical()
    for key in ("operation_id", "created_at", "expires_at"):
        data.pop(key)
    return canonical_sha256(data)


class OperationStore:
    """Operaciones pendientes, decisiones del operador y resultados, solo en memoria del proceso.

    Las aprobaciones no se leen de disco ni llegan por MCP: solo las registra el aprobador local.
    En disco queda únicamente la auditoría (sin valores ni credenciales).
    """

    def __init__(self, state_dir: Path | str, clock: Callable[[], float] = time.time):
        self.dir = Path(state_dir)
        self.audit_file = self.dir / "audit.jsonl"
        self._clock = clock
        self._lock = threading.Lock()
        self._ops: dict[str, Operation] = {}
        self._decisions: dict[str, bool] = {}
        self._events: dict[str, threading.Event] = {}
        self._results: dict[str, dict] = {}

    def add(self, op: Operation) -> None:
        with self._lock:
            self._ops[op.operation_id] = op
            self._events[op.operation_id] = threading.Event()

    def find_equivalent(self, op: Operation) -> Operation | None:
        key = content_sha256(op)
        with self._lock:
            for other in self._ops.values():
                if (other.tool == op.tool and self._clock() <= other.expires_at
                        and self._decisions.get(other.operation_id) is not False and content_sha256(other) == key):
                    return other
        return None

    def result_for(self, operation_id: Any) -> dict | None:
        with self._lock:
            return self._results.get(operation_id) if isinstance(operation_id, str) else None

    def get(self, operation_id: Any, tool: str) -> Operation:
        if not isinstance(operation_id, str) or not _OPERATION_ID_RE.fullmatch(operation_id):
            raise InvalidParameterError("operation_id inválido.")
        with self._lock:
            op = self._ops.get(operation_id)
        if op is not None and self._clock() > op.expires_at:
            self.consume(op)
            op = None
        if op is None:
            raise InvalidParameterError("operation_id inválido o expirado; prepare la operación de nuevo.")
        if op.tool != tool:
            raise InvalidParameterError("operation_id no corresponde a esta herramienta.")
        return op

    def record_decision(self, operation_id: str, payload_sha256: str, approved: bool) -> None:
        """Invocado solo por el aprobador local. Ignora decisiones de operaciones inexistentes o alteradas."""
        with self._lock:
            op = self._ops.get(operation_id)
            if op is None or op.sha256 != payload_sha256 or self._clock() > op.expires_at:
                return
            self._decisions[operation_id] = bool(approved)
            event = self._events.get(operation_id)
        self.audit("approved" if approved else "rejected_by_operator", op, approver=APPROVAL_MECHANISM)
        if event is not None:
            event.set()

    def wait_decision(self, op: Operation, timeout: float) -> bool | None:
        event = self._events.get(op.operation_id)
        if event is not None and timeout > 0:
            event.wait(timeout)
        with self._lock:
            return self._decisions.get(op.operation_id)

    def consume(self, op: Operation, result: dict | None = None) -> None:
        with self._lock:
            self._ops.pop(op.operation_id, None)
            self._decisions.pop(op.operation_id, None)
            self._events.pop(op.operation_id, None)
            if result is not None:
                self._results[op.operation_id] = result

    def audit(self, event: str, op: Operation | None = None, **data: Any) -> None:
        """Auditoría local: nunca valores de campos, textos ni credenciales."""
        entry = {"ts": _utc(self._clock()), "event": event}
        if op is not None:
            entry.update({"operation_id": op.operation_id, "tool": op.tool, "project": op.project,
                          "target_id": op.target_id, "payload_sha256": op.sha256,
                          "fields": op.display.get("fields_affected", [])})
        entry.update(data)
        with self._lock:
            self.dir.mkdir(parents=True, exist_ok=True)
            with self.audit_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


# ------------------------------------------------------ aprobador humano local

_MB_YESNO, _MB_ICONWARNING, _MB_DEFBUTTON2 = 0x4, 0x30, 0x100
_MB_SYSTEMMODAL, _MB_SETFOREGROUND, _MB_TOPMOST = 0x1000, 0x10000, 0x40000
_IDYES = 6
_UOI_NAME = 2


def approval_text(op: Operation) -> str:
    """Texto del diálogo: lo que se aplicará, en lenguaje legible, con la huella del payload."""
    lines = [op.display.get("summary", op.tool), f"Proyecto: {op.project}", "", "Cambios:"]
    for change in op.display.get("changes", []):
        parts = []
        for key, value in change.items():
            if isinstance(value, str) and "<" in value:
                value = boards.html_to_text(value)
            text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
            parts.append(f"{key}: {text[:400]}")
        lines.append("- " + " | ".join(parts))
    lines += ["", f"Operación: {op.operation_id}   Huella: {op.sha256[:16]}", f"Vence (UTC): {_utc(op.expires_at)}",
              "", "¿Aprueba aplicar este cambio en Azure DevOps con su identidad?",
              "Si no reconoce esta solicitud, pulse No."]
    return "\n".join(lines)[:3500]


class LocalDialogApprover:
    """Aprobación humana mediante un diálogo nativo de Windows abierto por el proceso del servidor.

    El diálogo aparece en el escritorio interactivo del operador (equipo donde corre el túnel). La decisión
    se registra en memoria del proceso; no existe ruta MCP, de red ni de disco para inyectarla.
    """

    name = APPROVAL_MECHANISM

    def __init__(self) -> None:
        self._busy = threading.Lock()

    @staticmethod
    def available() -> tuple[bool, str]:
        if sys.platform != "win32":
            return False, "solo disponible en Windows"
        try:
            import ctypes
            import ctypes.wintypes as wintypes
            user32 = ctypes.windll.user32
            station = user32.GetProcessWindowStation()
            buffer = ctypes.create_unicode_buffer(64)
            needed = wintypes.DWORD()
            if not station or not user32.GetUserObjectInformationW(station, _UOI_NAME, buffer,
                                                                   ctypes.sizeof(buffer), ctypes.byref(needed)):
                return False, "no se pudo determinar la estación de ventanas"
        except (AttributeError, OSError):
            return False, "user32 no disponible"
        if buffer.value.casefold() != "winsta0":
            return False, "el proceso no está en el escritorio interactivo (WinSta0)"
        return True, "ok"

    def request(self, op: Operation, on_decision: Callable[[bool], None]) -> None:
        if not self._busy.acquire(blocking=False):
            raise ApprovalRequiredError("Ya hay un diálogo de aprobación abierto en el equipo local; respóndalo primero.")

        def worker() -> None:
            approved = False
            try:
                import ctypes
                flags = _MB_YESNO | _MB_ICONWARNING | _MB_DEFBUTTON2 | _MB_SYSTEMMODAL | _MB_SETFOREGROUND | _MB_TOPMOST
                approved = ctypes.windll.user32.MessageBoxW(
                    None, approval_text(op),
                    op.display.get("dialog_title", "MCP-LOCAL-AZUREBG - Aprobar cambio en Azure Boards"),
                    flags) == _IDYES
            except Exception:
                approved = False
            finally:
                self._busy.release()
                on_decision(approved)

        threading.Thread(target=worker, name="boards-write-approval", daemon=True).start()


def write_readiness(approver_cls: type = LocalDialogApprover) -> dict:
    """Requisitos para registrar herramientas de escritura. Sin valores de credenciales."""
    reasons = []
    if not azdo.devops_pat(WRITE_PAT_ENV).strip():
        reasons.append(f"falta {azdo.PAT_ENV}")
    try:
        WritePolicy.load()
    except ConfigurationError as err:
        reasons.append(str(err))
    ok, why = approver_cls.available()
    if not ok:
        reasons.append(f"aprobación local no disponible: {why}")
    return {"ready": not reasons, "reasons": reasons, "real_writes": real_writes_enabled(),
            "approval": APPROVAL_MECHANISM}


# ------------------------------------------------------------- validaciones

def _text(value: Any, label: str, limit: int, multiline: bool = False) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InvalidParameterError(f"{label} es obligatorio y debe ser texto.")
    value = value.strip()
    if len(value) > limit:
        raise InvalidParameterError(f"{label} supera {limit} caracteres.")
    allowed = "\n\t" if multiline else ""
    if any((ord(c) < 32 and c not in allowed) or ord(c) == 127 for c in value):
        raise InvalidParameterError(f"{label} contiene caracteres de control no permitidos.")
    return value


def _number(value: Any, label: str, minimum: float, maximum: float, integer: bool = False) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or (integer and not isinstance(value, int)):
        raise InvalidParameterError(f"{label} debe ser numérico.")
    if not minimum <= value <= maximum:
        raise InvalidParameterError(f"{label} debe estar entre {minimum} y {maximum}.")
    return value


def _criteria(value: Any) -> list[str]:
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not items or len(items) > MAX_CRITERIA:
        raise InvalidParameterError(f"acceptance_criteria debe ser una lista de 1 a {MAX_CRITERIA} elementos.")
    return [_text(i, "Criterio de aceptación", MAX_CRITERION_CHARS) for i in items]


def html_paragraphs(text: str) -> str:
    blocks = [b.strip() for b in re.split(r"\n\s*\n", text) if b.strip()]
    return "".join("<p>" + html.escape(b).replace("\n", "<br>") + "</p>" for b in blocks)


def html_list(items: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{html.escape(i)}</li>" for i in items) + "</ul>"


def classification_segments(project_name: str, value: Any, label: str) -> tuple[str, list[str]]:
    path = _text(value, label, MAX_PATH_CHARS)
    segments = path.split("\\")
    if segments[0].casefold() != project_name.casefold():
        raise InvalidParameterError(f"{label} debe pertenecer al proyecto.")
    for s in segments[1:]:
        if not s.strip() or s in (".", "..") or any(c in _PATH_FORBIDDEN for c in s):
            raise InvalidParameterError(f"{label} contiene segmentos no permitidos.")
    return "\\".join([project_name] + segments[1:]), segments[1:]


def normalize_title(title: str) -> str:
    return re.sub(r"[\W_]+", " ", title.casefold()).strip()


def _relation_id(relation: dict) -> int | None:
    match = re.search(r"/workItems/(\d+)$", str(relation.get("url", "")), re.I)
    return int(match.group(1)) if match else None


# ------------------------------------------------------------------- cliente

class BoardsWriteClient:
    """Escritura controlada: cada método prepara una operación o ejecuta una operación aprobada."""

    def __init__(self, pat: str, policy: WritePolicy, store: OperationStore, approver: Any,
                 transport: boards.BoardsTransport | None = None, real_writes: bool | None = None,
                 timeout: float = azdo.TIMEOUT_SECONDS, clock: Callable[[], float] = time.time,
                 approval_wait: float = APPROVAL_WAIT_SECONDS):
        if not isinstance(pat, str) or not pat.strip():
            raise ConfigurationError(f"Credencial de escritura de Azure Boards no configurada ({azdo.PAT_ENV}).")
        if approver is None:
            raise ConfigurationError("No hay mecanismo de aprobación humana configurado.")
        self._transport = transport or urllib_write_transport
        # Lecturas de verificación con el mismo PAT; el lector solo permite GET y POST de consulta.
        self._reader = boards.BoardsClient(pat, policy.projects, transport=self._transport, timeout=timeout)
        self._auth_header = self._reader._auth_header
        self._policy = policy
        self._store = store
        self._approver = approver
        self._allow_writes = real_writes_enabled() if real_writes is None else real_writes
        self._timeout = timeout
        self._clock = clock
        self._approval_wait = approval_wait
        self._executions = 0

    @classmethod
    def from_environment(cls) -> "BoardsWriteClient":
        readiness = write_readiness()
        if not readiness["ready"]:
            raise ConfigurationError("Escritura no disponible: " + "; ".join(readiness["reasons"]) + ".")
        return cls(azdo.devops_pat(WRITE_PAT_ENV), WritePolicy.load(), OperationStore(default_state_dir()),
                   LocalDialogApprover())

    def __repr__(self) -> str:
        return "BoardsWriteClient(<credencial oculta>)"

    # -- infraestructura

    @staticmethod
    def _url(project_id: str, segments: tuple[str, ...], query: Mapping[str, str], api_version: str) -> str:
        parts = (azdo.ORGANIZATION, project_id, "_apis") + tuple(segments)
        path = "/" + "/".join(urllib.parse.quote(s, safe="") for s in parts)
        params = dict(query)
        params["api-version"] = api_version
        url = urllib.parse.urlunsplit(("https", azdo.BASE_HOST, path, urllib.parse.urlencode(params), ""))
        check = urllib.parse.urlsplit(url)
        if check.scheme != "https" or check.hostname != azdo.BASE_HOST or check.username or check.port:
            raise ConfigurationError("URL de Azure DevOps inválida.")
        return url

    def _send(self, op: Operation, validate_only: bool = False, expand_relations: bool = False) -> dict:
        query = {"validateOnly": "true"} if validate_only else {}
        if expand_relations:
            query["$expand"] = "relations"
        return self._write_request(op.method, op.project_id, op.segments, op.body, op.content_type,
                                   op.api_version, query)

    def _write_request(self, method: str, project_id: str, segments: tuple[str, ...], body: Any,
                       content_type: str, api_version: str, query: Mapping[str, str]) -> dict:
        if not self._allow_writes:
            raise WriteDisabledError(f"Escritura real deshabilitada ({REAL_WRITES_ENV} no definida).")
        url = self._url(project_id, segments, query, api_version)
        assert_allowed_write(method, url)
        headers = {
            "Authorization": self._auth_header,
            "Accept": "application/json",
            "Content-Type": content_type,
            "User-Agent": "MCP-LOCAL-AZUREBG/0.5 (controlled-write)",
            "X-TFS-FedAuthRedirect": "Suppress",
        }
        response = self._transport(method, url, headers, json.dumps(body).encode("utf-8"),
                                   self._timeout, azdo.MAX_RESPONSE_BYTES)
        if response.status == 400:
            raise InvalidParameterError("Azure DevOps rechazó la operación (HTTP 400); revise reglas y campos del tipo.")
        if response.status in (409, 412):
            raise ConflictError(f"Conflicto de concurrencia (HTTP {response.status}); relea el work item y prepare de nuevo.")
        azdo.AzureDevOpsClient._raise_for_status(response)
        return azdo.AzureDevOpsClient._json(response)

    def _new_operation(self, tool: str, project: dict, method: str, segments: tuple[str, ...], body: Any,
                       display: dict, target_id: int | None = None, expected_rev: int | None = None,
                       checks: dict | None = None, content_type: str = "application/json-patch+json",
                       api_version: str = azdo.API_VERSION) -> Operation:
        now = self._clock()
        return Operation(secrets.token_hex(8), tool, project["name"], project["id"], method, segments, api_version,
                         content_type, body, target_id, expected_rev, checks or {}, display, now,
                         now + OPERATION_TTL_SECONDS)

    def _preview(self, op: Operation, remote: str, reused: bool = False) -> dict:
        return {
            "status": "pending_approval",
            "operation_id": op.operation_id,
            "expires_at": _utc(op.expires_at),
            "payload_sha256": op.sha256,
            **op.display,
            "request": {"method": op.method, "api_version": op.api_version, "body": op.body},
            "remote_validation": remote,
            "reused_pending_operation": reused,
            "approval": ("Se abrió un diálogo de aprobación en el equipo del operador (donde corre el túnel). "
                         "Revise el cambio y pulse Sí; luego ejecute esta herramienta solo con operation_id. "
                         "Una confirmación escrita en el chat no aprueba la operación."),
            "approval_mechanism": APPROVAL_MECHANISM,
            "real_write_requests_allowed": self._allow_writes,
        }

    def _register(self, op: Operation) -> dict:
        existing = self._store.find_equivalent(op)
        if existing is not None:
            # Idempotencia de preparación: no se abre otro diálogo para el mismo cambio.
            return self._preview(existing, "ya validada", reused=True)
        remote = "not_executed (escritura real deshabilitada)"
        if self._allow_writes and op.content_type == "application/json-patch+json":
            self._send(op, validate_only=True)
            remote = "ok (validateOnly)"
        self._store.add(op)
        try:
            self._approver.request(op, lambda ok: self._store.record_decision(op.operation_id, op.sha256, ok))
        except AzureDevOpsError:
            self._store.consume(op)
            raise
        self._store.audit("prepared", op, approver=APPROVAL_MECHANISM)
        return self._preview(op, remote)

    @staticmethod
    def _execute_only(operation_id: Any, **others: Any) -> None:
        if any(v is not None for v in others.values()):
            raise InvalidParameterError("Para ejecutar envíe solo operation_id; la operación aprobada no se puede modificar.")

    # -- lecturas de soporte

    def _load_item(self, work_item_id: Any) -> tuple[dict, dict, list[dict]]:
        wid = boards.validate_work_item_id(work_item_id)
        data = self._reader._request("GET", ("wit", "workitems", str(wid)), {"$expand": "relations"})
        fields = data.get("fields") or {}
        self._reader._ensure_item_authorized(fields)
        relations = [r for r in data.get("relations") or [] if isinstance(r, dict)]
        return data, fields, relations

    def get_work_item_for_update(self, work_item_id: int) -> dict:
        return self._item_state(work_item_id)[0]

    def _item_state(self, work_item_id: Any) -> tuple[dict, dict]:
        """(vista pública redactada, campos originales). Los originales solo se usan internamente."""
        data, fields, relations = self._load_item(work_item_id)
        redactions = boards._Redactions()

        def ids(rel: str) -> list[int]:
            return [i for r in relations if r.get("rel") == rel and (i := _relation_id(r)) is not None]

        current = {}
        for key, ref in UPDATABLE_FIELDS.items():
            value = fields.get(ref)
            if key == "assigned_to":
                current[key] = boards.display_name(value)
            elif isinstance(value, str):
                current[key] = redactions.clean(value, boards.MAX_TEXT_CHARS)[0]
            else:
                current[key] = value
        parents = ids(PARENT_REL)
        return {
            "id": data.get("id"), "rev": data.get("rev"), "project": fields.get("System.TeamProject"),
            "type": fields.get("System.WorkItemType"), "parent_id": parents[0] if parents else None,
            "child_ids": ids(CHILD_REL), "related_ids": ids(RELATED_REL), "fields": current,
            "redactions": redactions.count,
        }, fields

    def _type_definition(self, project: dict, work_item_type: str) -> tuple[dict, dict]:
        wit = self._reader._request("GET", ("wit", "workitemtypes", work_item_type), project=project["id"])
        if wit.get("isDisabled"):
            raise InvalidParameterError("El tipo de work item está deshabilitado en el proyecto.")
        fields = self._reader._request("GET", ("wit", "workitemtypes", work_item_type, "fields"),
                                       {"$expand": "All"}, project=project["id"])
        by_ref = {f["referenceName"]: f for f in fields.get("value", [])
                  if isinstance(f, dict) and isinstance(f.get("referenceName"), str)}
        return wit, by_ref

    def _check_classification(self, project: dict, group: str, value: Any, label: str) -> str:
        full, relative = classification_segments(project["name"], value, label)
        self._reader._request("GET", ("wit", "classificationnodes", group, *relative), project=project["id"])
        return full

    def _duplicates(self, project: dict, work_item_type: str, title: str, child_ids: list[int]) -> list[int]:
        target = normalize_title(title)
        found: set[int] = set()
        if child_ids:
            batch = self._reader._request("POST", ("wit", "workitemsbatch"), body={
                "ids": child_ids[:boards.MAX_ITEMS], "errorPolicy": "omit",
                "fields": ["System.Title", "System.WorkItemType", "System.State"]})
            for item in batch.get("value", []):
                f = (item or {}).get("fields") or {}
                if f.get("System.State") != "Removed" and normalize_title(str(f.get("System.Title", ""))) == target:
                    found.add(item["id"])
        query = (
            "SELECT [System.Id] FROM WorkItems WHERE "
            f"[System.TeamProject] = '{project['name'].replace(chr(39), chr(39) * 2)}' "
            f"AND [System.WorkItemType] = '{work_item_type}' "
            f"AND [System.Title] = '{title.replace(chr(39), chr(39) * 2)}' "
            "AND [System.State] <> 'Removed'"
        )
        result = self._reader._request("POST", ("wit", "wiql"), {"$top": "5"}, body={"query": query})
        found.update(w["id"] for w in result.get("workItems", []) if isinstance(w, dict) and isinstance(w.get("id"), int))
        return sorted(found)

    def _check_assignee(self, value: Any) -> str:
        identity = _text(value, "assigned_to", 256)
        allowed = {i.casefold(): i for i in self._policy.assignable_identities}
        if identity.casefold() not in allowed:
            raise InvalidParameterError("Asignación fuera del alcance autorizado (assignable_identities).")
        return allowed[identity.casefold()]

    # -- create_work_item

    def create_work_item(self, project: str | None = None, title: str | None = None,
                         work_item_type: str | None = None, parent_id: int | None = None,
                         description: str | None = None, acceptance_criteria: list[str] | None = None,
                         area_path: str | None = None, iteration_path: str | None = None,
                         assigned_to: str | None = None, operation_id: str | None = None) -> dict:
        if operation_id is not None:
            self._execute_only(operation_id, project=project, title=title, work_item_type=work_item_type,
                               parent_id=parent_id, description=description, acceptance_criteria=acceptance_criteria,
                               area_path=area_path, iteration_path=iteration_path, assigned_to=assigned_to)
            return self._execute(operation_id, "create_work_item")
        self._policy.require_operation("create_work_item")
        title = _text(title, "title", MAX_TITLE_CHARS)
        p = self._reader._resolve_project(project)
        canonical = {t.casefold(): t for t in self._policy.create_types}
        wtype = canonical.get(str(work_item_type or "Task").casefold())
        if wtype is None:
            raise InvalidParameterError(f"Tipo no permitido para creación. Permitidos: {', '.join(self._policy.create_types)}.")
        wit, type_fields = self._type_definition(p, wtype)
        notes: list[str] = []
        validations: list[str] = [f"Proyecto autorizado: {p['name']}", f"Tipo permitido y habilitado: {wtype}"]

        parent = parent_fields = None
        if parent_id is not None:
            parent, parent_fields = self._item_state(parent_id)
            if str(parent["project"]).casefold() != p["name"].casefold():
                raise InvalidParameterError("El work item padre pertenece a otro proyecto.")
            if parent["type"] not in self._policy.parent_types:
                raise InvalidParameterError(
                    f"El padre debe ser de tipo {', '.join(self._policy.parent_types)} (boards_write_policy.json).")
            validations.append(f"Padre {parent['id']} existe en el proyecto (tipo {parent['type']}, "
                               f"{len(parent['child_ids'])} hijos actuales)")

        duplicates = self._duplicates(p, wtype, title, parent["child_ids"] if parent else [])
        if duplicates:
            raise DuplicateError(f"Ya existe un work item equivalente: {', '.join(map(str, duplicates))}.")
        validations.append("Sin duplicados por título (hijos del padre y proyecto)")

        patch = [{"op": "add", "path": f"/fields/{TITLE_FIELD}", "value": title}]
        changes = [{"field": TITLE_FIELD, "new": title}]
        description_html = html_paragraphs(_text(description, "description", MAX_LONG_TEXT_CHARS, True)) if description else ""
        if acceptance_criteria is not None:
            criteria = _criteria(acceptance_criteria)
            if CRITERIA_FIELD in type_fields:
                patch.append({"op": "add", "path": f"/fields/{CRITERIA_FIELD}", "value": html_list(criteria)})
                changes.append({"field": CRITERIA_FIELD, "new": criteria})
            else:
                description_html += "<p><b>Criterios de aceptación</b></p>" + html_list(criteria)
                notes.append(f"El tipo {wtype} no tiene {CRITERIA_FIELD}; los criterios se incluyen en la descripción.")
        if description_html:
            if DESCRIPTION_FIELD not in type_fields:
                raise InvalidParameterError(f"El tipo {wtype} no tiene el campo {DESCRIPTION_FIELD}.")
            patch.append({"op": "add", "path": f"/fields/{DESCRIPTION_FIELD}", "value": description_html})
            changes.append({"field": DESCRIPTION_FIELD, "new": description_html})

        area = iteration = None
        if area_path is not None:
            area = self._check_classification(p, "Areas", area_path, "area_path")
        elif parent_fields and isinstance(parent_fields.get("System.AreaPath"), str):
            area = parent_fields["System.AreaPath"]
            notes.append("Área heredada del padre.")
        if iteration_path is not None:
            iteration = self._check_classification(p, "Iterations", iteration_path, "iteration_path")
        elif parent_fields and isinstance(parent_fields.get("System.IterationPath"), str):
            iteration = parent_fields["System.IterationPath"]
            notes.append("Iteración heredada del padre.")
        for ref, value in (("System.AreaPath", area), ("System.IterationPath", iteration)):
            if value:
                patch.append({"op": "add", "path": f"/fields/{ref}", "value": value})
                changes.append({"field": ref, "new": value})
        if assigned_to is not None:
            identity = self._check_assignee(assigned_to)
            patch.append({"op": "add", "path": "/fields/System.AssignedTo", "value": identity})
            changes.append({"field": "System.AssignedTo", "new": identity})

        provided = {op["path"].removeprefix("/fields/") for op in patch}
        missing = sorted(ref for ref, f in type_fields.items()
                         if f.get("alwaysRequired") and f.get("defaultValue") in (None, "")
                         and ref not in provided and ref not in SYSTEM_MANAGED_FIELDS)
        if missing:
            raise InvalidParameterError(f"Faltan campos obligatorios del proceso: {', '.join(missing)}.")
        validations.append("Campos obligatorios del proceso cubiertos")

        if parent:
            patch.append({"op": "add", "path": "/relations/-", "value": {
                "rel": PARENT_REL, "url": f"https://{azdo.BASE_HOST}/{azdo.ORGANIZATION}/_apis/wit/workItems/{parent['id']}"}})
            changes.append({"relation": "Parent", "work_item_id": parent["id"]})

        display = {
            "summary": f"Crear {wtype} en {p['name']}" + (f" como hijo de {parent['id']}" if parent else ""),
            "changes": changes, "validations": validations, "notes": notes,
            "fields_affected": sorted(provided),
        }
        op = self._new_operation("create_work_item", p, "POST", ("wit", "workitems", "$" + wtype), patch, display,
                                 checks={"title": title, "type": wtype, "parent_id": parent["id"] if parent else None})
        return self._register(op)

    # -- update_work_item

    def update_work_item(self, work_item_id: int | None = None, expected_rev: int | None = None,
                         changes: dict | None = None, operation_id: str | None = None) -> dict:
        if operation_id is not None:
            self._execute_only(operation_id, work_item_id=work_item_id, expected_rev=expected_rev, changes=changes)
            return self._execute(operation_id, "update_work_item")
        # Validación local antes de cualquier llamada de red.
        self._policy.require_operation("update_work_item")
        boards.validate_work_item_id(work_item_id)
        rev = _number(expected_rev, "expected_rev", 1, 2**31, integer=True)
        if not isinstance(changes, dict) or not changes or len(changes) > MAX_CHANGES:
            raise InvalidParameterError(f"changes debe tener entre 1 y {MAX_CHANGES} campos.")
        unknown = sorted(str(k) for k in changes if k not in UPDATABLE_FIELDS)
        if unknown:
            raise InvalidParameterError(f"Campos no permitidos: {', '.join(unknown)}. Permitidos: {', '.join(UPDATABLE_FIELDS)}.")
        current, raw_fields = self._item_state(work_item_id)
        if rev != current["rev"]:
            raise ConflictError(f"Revisión desactualizada: esperada {rev}, actual {current['rev']}. Relea el work item.")
        p = self._reader._resolve_project(current["project"])
        wit, type_fields = self._type_definition(p, current["type"])
        states = {s.get("name") for s in wit.get("states") or [] if isinstance(s, dict)}

        patch: list[dict] = [{"op": "test", "path": "/rev", "value": rev}]
        diff = []
        for key, value in changes.items():
            ref = UPDATABLE_FIELDS[key]
            if ref not in type_fields:
                raise InvalidParameterError(f"El tipo {current['type']} no tiene el campo {key}.")
            if key == "title":
                new = _text(value, key, MAX_TITLE_CHARS)
            elif key == "description":
                new = html_paragraphs(_text(value, key, MAX_LONG_TEXT_CHARS, True))
            elif key == "acceptance_criteria":
                new = html_list(_criteria(value))
            elif key == "state":
                new = _text(value, key, 64)
                if new not in states:
                    raise InvalidParameterError("Estado no válido para el tipo de work item.")
            elif key == "area_path":
                new = self._check_classification(p, "Areas", value, key)
            elif key == "iteration_path":
                new = self._check_classification(p, "Iterations", value, key)
            elif key == "assigned_to":
                new = self._check_assignee(value)
            elif key == "priority":
                new = _number(value, key, 1, 4, integer=True)
            elif key == "tags":
                new = _text(value, key, MAX_TAGS_CHARS)
            else:
                new = _number(value, key, 0, MAX_HOURS)
            if new == raw_fields.get(ref):
                continue
            patch.append({"op": "add", "path": f"/fields/{ref}", "value": new})
            diff.append({"field": ref, "old": current["fields"].get(key), "new": new})
        if not diff:
            raise InvalidParameterError("No hay cambios respecto del estado actual.")
        display = {
            "summary": f"Actualizar work item {current['id']} (rev {rev})",
            "changes": diff, "validations": [f"Proyecto autorizado: {p['name']}", f"Revisión vigente: {rev}"],
            "notes": [], "fields_affected": sorted(d["field"] for d in diff),
        }
        op = self._new_operation("update_work_item", p, "PATCH", ("wit", "workitems", str(current["id"])), patch,
                                 display, target_id=current["id"], expected_rev=rev)
        return self._register(op)

    # -- add_work_item_comment

    def add_work_item_comment(self, work_item_id: int | None = None, text: str | None = None,
                              operation_id: str | None = None) -> dict:
        if operation_id is not None:
            self._execute_only(operation_id, work_item_id=work_item_id, text=text)
            return self._execute(operation_id, "add_work_item_comment")
        self._policy.require_operation("add_work_item_comment")
        body_text = html_paragraphs(_text(text, "text", MAX_COMMENT_CHARS, True))
        current = self.get_work_item_for_update(work_item_id)
        p = self._reader._resolve_project(current["project"])
        display = {
            "summary": f"Agregar comentario al work item {current['id']}",
            "changes": [{"comment": body_text}], "validations": [f"Proyecto autorizado: {p['name']}"],
            "notes": [f"API de comentarios en preview ({COMMENTS_API_VERSION})."], "fields_affected": ["comment"],
        }
        op = self._new_operation("add_work_item_comment", p, "POST",
                                 ("wit", "workItems", str(current["id"]), "comments"), {"text": body_text}, display,
                                 target_id=current["id"], content_type="application/json",
                                 api_version=COMMENTS_API_VERSION)
        return self._register(op)

    # -- link_work_items

    def link_work_items(self, source_id: int | None = None, target_id: int | None = None,
                        link_type: str | None = None, operation_id: str | None = None) -> dict:
        if operation_id is not None:
            self._execute_only(operation_id, source_id=source_id, target_id=target_id, link_type=link_type)
            return self._execute(operation_id, "link_work_items")
        self._policy.require_operation("link_work_items")
        if link_type not in LINK_TYPES:
            raise InvalidParameterError("link_type debe ser parent, child o related.")
        if link_type not in self._policy.link_types:
            raise InvalidParameterError(f"link_type permitido por la política: {', '.join(self._policy.link_types)}.")
        if source_id == target_id:
            raise InvalidParameterError("No se puede relacionar un work item consigo mismo.")
        source = self.get_work_item_for_update(source_id)
        target = self.get_work_item_for_update(target_id)
        if str(source["project"]).casefold() != str(target["project"]).casefold():
            raise InvalidParameterError("Solo se permiten relaciones dentro del mismo proyecto.")
        # Primera activación: solo Task (tipos creables) bajo User Story (tipos padre) según la política.
        child, parent = (source, target) if link_type == "parent" else (target, source)
        if link_type in ("parent", "child") and (child["type"] not in self._policy.create_types
                                                  or parent["type"] not in self._policy.parent_types):
            raise InvalidParameterError(
                f"La política solo permite relacionar {', '.join(self._policy.create_types)} como hijo de "
                f"{', '.join(self._policy.parent_types)}.")
        rel = LINK_TYPES[link_type]
        existing = {"parent": [source["parent_id"]], "child": source["child_ids"], "related": source["related_ids"]}
        if target["id"] in existing[link_type]:
            raise DuplicateError("La relación ya existe.")
        if link_type == "parent":
            if source["parent_id"] is not None:
                raise ConflictError(f"El work item {source['id']} ya tiene padre ({source['parent_id']}).")
            if target["parent_id"] == source["id"]:
                raise ConflictError("La relación crearía un ciclo padre-hijo.")
        if link_type == "child":
            if target["parent_id"] is not None:
                raise ConflictError(f"El work item {target['id']} ya tiene padre ({target['parent_id']}).")
            if source["parent_id"] == target["id"]:
                raise ConflictError("La relación crearía un ciclo padre-hijo.")
        p = self._reader._resolve_project(source["project"])
        patch = self._relation_patch(source["rev"], rel, target["id"])
        display = {
            "summary": f"Relacionar {source['id']} con {target['id']} ({link_type}: {target['id']} es {link_type} de {source['id']})",
            "changes": [{"relation": rel, "source_id": source["id"], "target_id": target["id"]}],
            "validations": [f"Proyecto autorizado: {p['name']}", "Ambos work items existen", "Relación inexistente"],
            "notes": [], "fields_affected": ["relations"],
        }
        op = self._new_operation("link_work_items", p, "PATCH", ("wit", "workitems", str(source["id"])), patch,
                                 display, target_id=source["id"], expected_rev=source["rev"],
                                 checks={"target_id": target["id"], "link_type": link_type})
        return self._register(op)

    # -- ejecución

    def _execute(self, operation_id: str, tool: str) -> dict:
        previous = self._store.result_for(operation_id)
        if previous is not None:
            # Idempotencia: un reintento del mismo operation_id devuelve el resultado ya obtenido, sin reenviar.
            if previous.get("tool") != tool:
                raise InvalidParameterError("operation_id no corresponde a esta herramienta.")
            return {**previous, "replayed": True}
        op = self._store.get(operation_id, tool)
        if self._executions >= MAX_EXECUTIONS_PER_PROCESS:
            raise InvalidParameterError("Se alcanzó el límite de ejecuciones de esta sesión.")
        decision = self._store.wait_decision(op, self._approval_wait)
        if decision is None:
            raise ApprovalRequiredError("Aprobación pendiente: el operador debe pulsar Sí en el diálogo local del equipo "
                                        "donde corre el túnel; luego ejecute de nuevo con el mismo operation_id.")
        if decision is False:
            self._store.consume(op)
            raise ApprovalRequiredError("El operador rechazó la operación en el diálogo local.")
        if not self._allow_writes:
            self._store.audit("rejected", op, reason="write_disabled")
            raise WriteDisabledError(f"Escritura real deshabilitada ({REAL_WRITES_ENV} no definida).")
        try:
            # Revalidación previa: alcance, revisión vigente y duplicados.
            if op.expected_rev is not None and op.target_id is not None:
                current = self.get_work_item_for_update(op.target_id)
                if current["rev"] != op.expected_rev:
                    raise ConflictError("El work item cambió desde la preparación; prepare de nuevo.")
            if op.tool == "create_work_item":
                p = self._reader._resolve_project(op.project)
                child_ids = []
                if op.checks.get("parent_id"):
                    child_ids = self.get_work_item_for_update(op.checks["parent_id"])["child_ids"]
                if self._duplicates(p, op.checks["type"], op.checks["title"], child_ids):
                    raise DuplicateError("Apareció un work item equivalente desde la preparación.")
            elif op.target_id is not None:
                self.get_work_item_for_update(op.target_id)
            self._executions += 1
            if op.tool == "create_work_item":
                outcome = self._execute_create(op)
            else:
                result = self._send(op)
                outcome = {"status": "executed", "operation_id": op.operation_id, "tool": op.tool}
                if op.tool == "add_work_item_comment":
                    outcome.update({"work_item_id": op.target_id, "comment_id": result.get("id")})
                else:
                    state = self.get_work_item_for_update(op.target_id)
                    outcome.update({"work_item_id": state["id"], "rev": state["rev"]})
        except AzureDevOpsError as err:
            self._store.audit("failed", op, error_kind=err.kind)
            self._store.consume(op)
            raise
        self._store.consume(op, outcome)
        self._store.audit(outcome["status"], op, result_id=outcome.get("work_item_id"), result_rev=outcome.get("rev"))
        return outcome

    def _relation_patch(self, rev: int, rel: str, target_id: int) -> list[dict]:
        return [{"op": "test", "path": "/rev", "value": rev},
                {"op": "add", "path": "/relations/-", "value": {
                    "rel": rel, "url": f"https://{azdo.BASE_HOST}/{azdo.ORGANIZATION}/_apis/wit/workItems/{target_id}"}}]

    def _execute_create(self, op: Operation) -> dict:
        """Crea el work item con la relación padre en la misma solicitud y verifica el resultado real."""
        base = {"operation_id": op.operation_id, "tool": op.tool}
        try:
            created = self._send(op, expand_relations=True)
        except UpstreamError:
            # Resultado incierto (timeout, conexión o 5xx): no se reintenta; se buscan candidatos creados.
            p = self._reader._resolve_project(op.project)
            candidates = self._duplicates(p, op.checks["type"], op.checks["title"], [])
            return {**base, "status": "outcome_unknown", "possible_work_item_ids": candidates,
                    "message": "Azure DevOps no confirmó la creación. Verifique estos IDs antes de preparar de nuevo; "
                               "no se reintentó automáticamente."}
        new_id = created.get("id")
        if isinstance(new_id, bool) or not isinstance(new_id, int):
            raise UpstreamError("Azure DevOps no devolvió el ID del work item creado.")
        state = self.get_work_item_for_update(new_id)  # consulta del resultado real
        outcome = {**base, "status": "executed", "work_item_id": new_id, "rev": state["rev"],
                   "project": state["project"], "type": state["type"],
                   "web_url": f"https://{azdo.BASE_HOST}/{azdo.ORGANIZATION}/"
                              f"{urllib.parse.quote(op.project)}/_workitems/edit/{new_id}"}
        parent_id = op.checks.get("parent_id")
        if parent_id:
            linked = state["parent_id"] == parent_id
            if not linked:
                # La relación iba en el mismo JSON Patch; si no quedó, un único intento de enlace (parte del cambio aprobado).
                try:
                    self._write_request("PATCH", op.project_id, ("wit", "workitems", str(new_id)),
                                        self._relation_patch(state["rev"], PARENT_REL, parent_id),
                                        "application/json-patch+json", azdo.API_VERSION, {})
                    linked = self.get_work_item_for_update(new_id)["parent_id"] == parent_id
                except AzureDevOpsError:
                    linked = False
            outcome.update({"parent_id": parent_id, "parent_linked": linked})
            if not linked:
                outcome["status"] = "executed_partial"
                outcome["message"] = (f"El work item {new_id} se creó pero quedó sin relación con {parent_id}. "
                                      "No se eliminó; relaciónelo con link_work_items.")
        return outcome


# ---------------------------------------------------------- comandos locales

def _check_auth_main() -> int:
    """Validación de arranque: requisitos, PAT (solo lecturas) y aprobador local. No envía escrituras."""
    readiness = write_readiness()
    if not readiness["ready"]:
        print("[ERROR] Escritura Azure Boards no disponible: " + "; ".join(readiness["reasons"]), file=sys.stderr)
        return 2
    try:
        client = BoardsWriteClient.from_environment()
        authorized = client._reader._authorized_projects()
    except AzureDevOpsError as err:
        print(f"[ERROR] Validacion de escritura Azure Boards fallida ({err.kind}): {err}", file=sys.stderr)
        return 2
    print(f"[OK] PAT de escritura autenticado (lectura). Proyectos con escritura permitida y accesibles: {len(authorized)}. "
          f"Aprobacion: dialogo local disponible. Escritura real: {'HABILITADA' if readiness['real_writes'] else 'DESHABILITADA'}.")
    return 0 if authorized else 3


def _test_dialog_main() -> int:
    """Muestra un diálogo de prueba para confirmar que el aprobador local es visible. No aprueba nada."""
    ok, why = LocalDialogApprover.available()
    if not ok:
        print(f"[ERROR] Aprobación local no disponible: {why}", file=sys.stderr)
        return 2
    import ctypes
    result = ctypes.windll.user32.MessageBoxW(
        None, "Prueba del diálogo de aprobación de MCP-LOCAL-AZUREBG.\nNo se aprueba ninguna operación.",
        "MCP-LOCAL-AZUREBG - Prueba", _MB_YESNO | _MB_ICONWARNING | _MB_DEFBUTTON2 | _MB_SETFOREGROUND | _MB_TOPMOST)
    print(f"[OK] Diálogo visible; respuesta: {'Sí' if result == _IDYES else 'No'} (sin efecto).")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--check-auth"]:
        sys.exit(_check_auth_main())
    if sys.argv[1:] == ["--test-dialog"]:
        sys.exit(_test_dialog_main())
    print("Uso: python azure_boards_write.py --check-auth | --test-dialog", file=sys.stderr)
    sys.exit(64)
