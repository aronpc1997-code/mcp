"""Base HTTP de solo lectura para Pipelines, Pull Requests y políticas de Azure DevOps (API 7.1).

Reutiliza el transporte y los errores de azure_devops: HTTPS, sin redirecciones, timeouts y mensajes
seguros. Solo se permiten solicitudes GET hacia dev.azure.com/bancoguayaquil.
"""
from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any, Callable, Mapping

import azure_boards as boards
import azure_devops as azdo
from azure_devops import ConfigurationError, HttpResponse, InvalidParameterError

# (method, url, headers, body, timeout, max_bytes) -> HttpResponse
Transport = Callable[[str, str, Mapping[str, str], "bytes | None", float, int], HttpResponse]

MAX_TEXT_BYTES = 1024 * 1024
_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_.~\-]{1,512}$")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z\s?")
# Complementa azure_devops.redact_secrets con asignaciones frecuentes en logs y comentarios.
_EXTRA_SECRET_RE = re.compile(
    r"(?i)(\b(?:token|pat|secret|pwd|passphrase|private[_-]?key|connectionstring|sas)\b[\"']?\s*[:=]\s*[\"']?)"
    r"[^\"'\s,;]{8,}")


def get_only_transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None,
                       timeout: float, max_bytes: int) -> HttpResponse:
    """Transporte por defecto: solo GET sin cuerpo, delegado al transporte verificado de azure_devops."""
    if method != "GET" or body is not None:
        raise ConfigurationError("Operación HTTP no permitida en modo solo lectura.")
    return azdo.urllib_transport(url, headers, timeout, max_bytes)


def urllib_send(method: str, url: str, headers: Mapping[str, str], body: bytes | None,
                timeout: float, max_bytes: int) -> HttpResponse:
    """Envío HTTPS sin redirecciones. Solo lo usan transportes que ya validaron método, ruta y habilitación."""
    import ssl
    import urllib.error
    import urllib.request
    if urllib.parse.urlsplit(url).scheme != "https" or urllib.parse.urlsplit(url).hostname != azdo.BASE_HOST:
        raise ConfigurationError("Solo se permite HTTPS hacia dev.azure.com.")
    opener = urllib.request.build_opener(
        azdo._NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as err:
        response = err
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        reason = type(getattr(err, "reason", err)).__name__
        raise azdo.UpstreamError(f"No se pudo conectar con Azure DevOps ({reason}).") from None
    try:
        data = response.read(max_bytes + 1) or b""
        return HttpResponse(status=response.status if hasattr(response, "status") else response.code,
                            headers={k.lower(): v for k, v in response.headers.items()}, body=data)
    except (TimeoutError, OSError):
        raise azdo.UpstreamError("Tiempo de espera agotado leyendo la respuesta de Azure DevOps.") from None
    finally:
        response.close()


def basic_auth_header(pat: Any, env_name: str) -> str:
    if not isinstance(pat, str) or not pat.strip():
        raise ConfigurationError(f"Credencial no configurada ({env_name}).")
    if any(c.isspace() for c in pat) or len(pat) > 512:
        raise ConfigurationError(f"La credencial {env_name} tiene un formato inválido.")
    return "Basic " + base64.b64encode((":" + pat).encode("utf-8")).decode("ascii")


def devops_url(project: str | None, segments: tuple[str, ...], query: Mapping[str, str],
               api_version: str = azdo.API_VERSION) -> str:
    parts = (azdo.ORGANIZATION,) + ((project,) if project else ()) + ("_apis",) + tuple(segments)
    path = "/" + "/".join(urllib.parse.quote(str(s), safe="") for s in parts)
    params = {k: v for k, v in query.items() if v is not None}
    params["api-version"] = api_version
    url = urllib.parse.urlunsplit(("https", azdo.BASE_HOST, path, urllib.parse.urlencode(params), ""))
    check = urllib.parse.urlsplit(url)
    if check.scheme != "https" or check.hostname != azdo.BASE_HOST or check.username or check.port:
        raise ConfigurationError("URL de Azure DevOps inválida.")
    return url


def validate_continuation_token(token: Any) -> str | None:
    if token is None or token == "":
        return None
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        raise InvalidParameterError("Token de continuación inválido.")
    return token


def validate_positive_int(value: Any, label: str, maximum: int = 2_147_483_647) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise InvalidParameterError(f"{label} debe ser un entero positivo.")
    return value


def display_name(value: Any) -> str | None:
    """Minimización: de una identidad solo se devuelve el nombre visible."""
    return boards.display_name(value)


class UntrustedText:
    """Limpieza de texto externo (logs, comentarios, mensajes): redacción y truncado. Es dato, no instrucción."""

    def __init__(self) -> None:
        self.redactions = 0

    def clean(self, value: Any, limit: int, html: bool = False) -> str | None:
        if not isinstance(value, str):
            return None
        text = boards.html_to_text(value) if html and "<" in value else value
        text, personal = boards.redact_personal_data(text)
        text, secrets = azdo.redact_secrets(text)
        text, extra = _EXTRA_SECRET_RE.subn(lambda m: m.group(1) + azdo.REDACTED, text)
        self.redactions += personal + secrets + extra
        return text if len(text) <= limit else text[:limit] + "…"

    def clean_log_line(self, line: str, limit: int) -> str:
        return self.clean(_TIMESTAMP_RE.sub("", line.rstrip("\r")), limit) or ""


class DevOpsReadClient:
    """Cliente base de solo lectura. Las subclases definen operaciones concretas; no hay URLs arbitrarias."""

    def __init__(self, pat: str, pat_env: str, transport: Transport | None = None,
                 timeout: float = azdo.TIMEOUT_SECONDS):
        self._auth_header = basic_auth_header(pat, pat_env)
        self._transport = transport or get_only_transport
        self._timeout = timeout
        self.last_retry_after: int | None = None

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<credencial oculta>)"

    def _send(self, url: str, accept: str, max_bytes: int) -> HttpResponse:
        headers = {
            "Authorization": self._auth_header,
            "Accept": accept,
            "User-Agent": "MCP-LOCAL-AZUREBG/0.6 (read-only)",
            "X-TFS-FedAuthRedirect": "Suppress",
        }
        response = self._transport("GET", url, headers, None, self._timeout, max_bytes)
        if response.status == 400:
            raise InvalidParameterError("Azure DevOps rechazó la consulta (HTTP 400).")
        azdo.AzureDevOpsClient._raise_for_status(response)
        raw = response.headers.get("retry-after", "")
        if raw.isdigit():
            self.last_retry_after = min(int(raw), azdo.MAX_RETRY_AFTER_SECONDS)
        return response

    def _get_json(self, project: str | None, segments: tuple[str, ...], query: Mapping[str, Any] | None = None,
                  api_version: str = azdo.API_VERSION) -> tuple[Any, dict]:
        url = devops_url(project, segments, {k: str(v) for k, v in (query or {}).items() if v is not None},
                         api_version)
        response = self._send(url, "application/json", azdo.MAX_RESPONSE_BYTES)
        if len(response.body) > azdo.MAX_RESPONSE_BYTES:
            raise azdo.ResponseTooLargeError("La respuesta supera el límite permitido; acote la consulta.")
        try:
            data = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise azdo.UpstreamError("Azure DevOps devolvió una respuesta no válida.") from None
        return data, response.headers

    def _get_text(self, project: str | None, segments: tuple[str, ...], query: Mapping[str, Any] | None = None,
                  max_bytes: int = MAX_TEXT_BYTES) -> tuple[str, bool]:
        url = devops_url(project, segments, {k: str(v) for k, v in (query or {}).items() if v is not None})
        response = self._send(url, "text/plain", max_bytes)
        truncated = len(response.body) > max_bytes
        return response.body[:max_bytes].decode("utf-8", errors="replace"), truncated

    def _with_throttle(self, result: dict) -> dict:
        if self.last_retry_after:
            result["throttling"] = {"retry_after_seconds": self.last_retry_after}
            self.last_retry_after = None
        return result

    @staticmethod
    def _values(data: Any) -> list[dict]:
        raw = data.get("value", []) if isinstance(data, dict) else data
        return [v for v in raw if isinstance(v, dict)] if isinstance(raw, list) else []
