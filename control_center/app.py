"""Servidor HTTP del panel: solo 127.0.0.1, sesión por token local, CSRF, Origin/Host validados, solo JSON."""
from __future__ import annotations

import hmac
import json
import logging
import logging.handlers
import secrets
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import VERSION, branding as brand, config, connectors, databases as dbadmin, processes, vault as vaultmod

log = logging.getLogger("control_center")
STATIC = Path(__file__).resolve().parent / "static"
STATIC_FILES = {"/": "index.html", "/index.html": "index.html", "/app.js": "app.js", "/app.css": "app.css"}
STATIC_TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}
SESSION_TTL = 12 * 3600
MAX_BODY = 64 * 1024
TASK_NAME = "MCP-LOCAL-AZUREBG Control Center"
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store", "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def token_path() -> Path:
    return config.state_dir() / "access.token"


def ensure_token() -> str:
    """Token de acceso en el perfil del usuario (ACL heredada de %LOCALAPPDATA%: solo el usuario)."""
    path = token_path()
    if path.exists():
        value = path.read_text(encoding="utf-8").strip()
        if len(value) >= 32:
            return value
    path.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_urlsafe(32)
    path.write_text(value, encoding="utf-8")
    return value


class ApiError(Exception):
    def __init__(self, status: int, message: str, **extra):
        super().__init__(message)
        self.status, self.extra = status, extra


class ControlCenter:
    """Estado compartido del panel (configuración, almacén, procesos)."""

    def __init__(self, vault=None, inspector=None, chatgpt=None, port: int | None = None, token: str | None = None,
                 databases=None):
        self.vault = vault if vault is not None else vaultmod.WindowsVault()
        self.databases = databases or dbadmin.DatabaseAdmin()
        self.inspector = inspector or processes.ProcessInspector()
        self.cfg_lock = threading.RLock()
        self._cfg = self._initial_config()
        self.port = port or self._cfg["port"]
        self.token = token or ensure_token()
        self.chatgpt = chatgpt or processes.ChatGPTManager(self.vault, self.inspector, self.config)
        self.sessions: dict[str, dict] = {}
        self.failed_logins: list[float] = []
        self.started_at = processes._now()
        self.redactor = processes.Redactor()
        self.refresh_redactor()

    @staticmethod
    def _initial_config() -> dict:
        cfg = config.load()
        if not config.config_path().exists():
            caps = config.claude_caps_from_mcp_json()
            if caps:
                cfg["profiles"]["claude"]["capabilities"] = {k: k in caps for k in config.CAP_BY_KEY}
        return cfg

    def config(self) -> dict:
        with self.cfg_lock:
            return json.loads(json.dumps(self._cfg))

    def refresh_redactor(self):
        values = []
        for name in vaultmod.CREDENTIALS:
            try:
                value = self.vault.get(name)
            except vaultmod.VaultError:
                value = None
            if value:
                values.append(value)
        self.redactor.secrets = values

    # --- sesiones

    def login(self, token: str) -> tuple[str, str]:
        now = time.time()
        self.failed_logins = [t for t in self.failed_logins if now - t < 60]
        if len(self.failed_logins) >= 5:
            raise ApiError(429, "Demasiados intentos; espere un minuto.")
        if not isinstance(token, str) or not hmac.compare_digest(token.encode(), self.token.encode()):
            self.failed_logins.append(now)
            log.warning("Intento de acceso al panel con token inválido.")
            raise ApiError(401, "Token inválido.")
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.sessions = {k: v for k, v in self.sessions.items() if now - v["created"] < SESSION_TTL}
        self.sessions[sid] = {"csrf": csrf, "created": now}
        return sid, csrf

    def session(self, sid: str | None) -> dict | None:
        item = self.sessions.get(sid or "")
        if item and time.time() - item["created"] < SESSION_TTL:
            return item
        return None

    # --- vistas

    def status(self) -> dict:
        cfg = self.config()
        chatgpt = self.chatgpt.status()
        return {
            "manager": {"state": "en_ejecucion", "version": VERSION, "started_at": self.started_at,
                        "port": self.port, "autostart_task": autostart_task_status()},
            "server_version": _server_version(),
            "connector": {"id": config.CONNECTOR.id, "name": config.CONNECTOR.display_name,
                          "description": config.CONNECTOR.description},
            "connectors": connectors.catalog(),
            "chatgpt": {**chatgpt, "configured": config.enabled(cfg, "chatgpt"),
                        "autostart": cfg["autostart"]["chatgpt"]},
            "claude": processes.claude_status(self.inspector),
            "credentials": vaultmod.summary(self.vault),
        }

    def capabilities(self) -> dict:
        cfg = self.config()
        running = self.chatgpt._launch().get("capabilities") if self.chatgpt.status().get("managed") else None
        claude_cfg = config.claude_caps_from_mcp_json()
        items = []
        for cap in config.CAPABILITIES:
            items.append({k: cap.get(k) for k in ("key", "switch", "label", "description", "write", "scopes",
                                                   "credentials", "approval")} | {
                "chatgpt": {"configured": cfg["profiles"]["chatgpt"]["capabilities"][cap["key"]],
                            "running": None if running is None else cap["key"] in running,
                            "confirmed": bool(cfg["confirmations"]["chatgpt"].get(cap["key"]))},
                "claude": {"configured": cfg["profiles"]["claude"]["capabilities"][cap["key"]],
                           "in_mcp_json": cap["key"] in claude_cfg,
                           "confirmed": bool(cfg["confirmations"]["claude"].get(cap["key"]))},
                "requires_restart": True})
        return {"items": items, "hot_reload": False,
                "note": "server.py registra las herramientas al arrancar: todo cambio requiere reinicio."}

    def validate_change(self, body: dict) -> tuple[dict, dict, dict]:
        old = self.config()
        merged = json.loads(json.dumps(old))
        for key in ("port", "log_level", "log_max_kb"):
            if key in body:
                merged[key] = body[key]
        if "autostart" in body:
            merged["autostart"] = {**merged["autostart"], **body["autostart"]}
        if "profiles" in body:
            for client in config.CLIENTS:
                caps = ((body["profiles"] or {}).get(client) or {}).get("capabilities")
                if caps is not None:
                    merged["profiles"][client]["capabilities"] = caps
        try:
            new = config.validate(merged)
        except config.ConfigError as err:
            raise ApiError(400, str(err)) from None
        d = config.diff(old, new)
        report = {c: config.dependency_report(config.enabled(new, c)) for c in config.CLIENTS}
        for client in config.CLIENTS:
            report[client]["credentials_missing"] = vaultmod.secrets_for(
                self.vault, client, config.required_credentials(client, config.enabled(new, client)))[1]
            report[client]["scopes"] = config.required_scopes(config.enabled(new, client))
        return old, new, {"diff": d, "checks": report,
                          "phrases": {c: {k: config.CAP_BY_KEY[k]["phrase"] for k in d[c]["needs_phrase"]}
                                      for c in config.CLIENTS}}

    def apply_change(self, body: dict) -> dict:
        old, new, info = self.validate_change(body)
        errors = [e for c in config.CLIENTS for e in info["checks"][c]["errors"]]
        if errors:
            raise ApiError(400, "Dependencias no satisfechas.", errors=errors)
        phrases = body.get("phrases") or {}
        d = info["diff"]
        # Obligatorias para lo que se habilita ahora; las demás pendientes pueden confirmarse en el mismo paso.
        missing = {c: config.check_phrases(new, c, phrases.get(c) or {}, d[c]["added"]) for c in config.CLIENTS}
        if any(missing.values()):
            raise ApiError(400, "Faltan frases de confirmación.", missing=missing)
        chat_status = self.chatgpt.status()
        must_restart = d["chatgpt"]["restart"] and chat_status.get("managed")
        if must_restart and not body.get("confirm_restart"):
            raise ApiError(409, "El cambio reinicia el túnel de ChatGPT: se cortan las conversaciones en curso y se "
                                "pierden las aprobaciones pendientes. Confirme el reinicio.", restart_required=True)
        with self.cfg_lock:
            backup = config.save(new)
            self._cfg = config.load()
        result = {"saved": True, "backup": backup.name if backup else None, "diff": d, "restarted": False}
        log.info("Configuración aplicada (copia %s): %s", result["backup"], json.dumps(d, ensure_ascii=False))
        if d["claude"]["restart"] and config.MCP_JSON.exists():
            mcp_backup = config.write_claude_caps(config.enabled(new, "claude"))
            result["claude"] = {"mcp_json_updated": True, "backup": mcp_backup.name,
                                "note": "Efectivo al abrir una nueva sesión de Claude Code (puede pedir aprobar el servidor)."}
        if must_restart:
            try:
                status = self.chatgpt.restart("cambio de configuración")
                healthy = status.get("local")
            except Exception as err:  # noqa: BLE001
                status, healthy = {"error": str(err)}, False
            result["restarted"], result["chatgpt"] = True, status
            if not healthy:
                result["rolled_back"] = self._rollback(backup, str(status.get("error") or "salud local no alcanzada"))
        if d["port_changed"]:
            result["port_note"] = "El nuevo puerto se usa al reiniciar el Control Center."
        return result

    def _rollback(self, backup: Path | None, reason: str) -> dict:
        log.error("Arranque tras el cambio fallido (%s); se restaura la configuración anterior.", reason)
        if backup is None:
            return {"ok": False, "message": "No había copia previa."}
        with self.cfg_lock:
            self._cfg = config.restore(backup)
        try:
            status = self.chatgpt.start("restauración tras fallo")
            ok = bool(status.get("local"))
        except Exception as err:  # noqa: BLE001
            ok, status = False, {"error": str(err)}
        log.info("Restauración %s.", "correcta" if ok else "sin salud local")
        return {"ok": ok, "reason": reason, "restored_from": backup.name, "chatgpt": status}

    def probe(self, client: str) -> dict:
        cfg = self.config()
        caps = config.enabled(cfg, client) if client == "chatgpt" else config.claude_caps_from_mcp_json()
        secrets_env, missing = vaultmod.secrets_for(self.vault, client, config.required_credentials(client, caps))
        secrets_env.pop("CONTROL_PLANE_API_KEY", None)  # el servidor de prueba no usa el túnel
        result = processes.probe_server(processes.base_env({**config.flag_env(caps), **secrets_env}))
        result["credentials_missing"] = [m for m in missing if m != "CONTROL_PLANE_API_KEY"]
        result["configured"] = caps
        return result

    def autostart(self):
        cfg = self.config()
        if not cfg["autostart"]["chatgpt"]:
            log.info("Inicio automático: ChatGPT no está marcado para arrancar.")
            return
        for attempt in range(cfg["autostart"]["retries"] + 1):
            try:
                self.chatgpt.start("inicio de sesión de Windows")
                return
            except Exception as err:  # noqa: BLE001
                retry = getattr(err, "retryable", False)
                log.warning("Inicio automático de ChatGPT, intento %s: %s", attempt + 1, err)
                if not retry or attempt == cfg["autostart"]["retries"]:
                    return
                time.sleep(cfg["autostart"]["retry_seconds"])


def _server_version() -> str | None:
    import re
    match = re.search(r'^VERSION = "([^"]+)"', config.SERVER_PY.read_text(encoding="utf-8"), re.M)
    return match.group(1) if match else None


def autostart_task_status() -> dict:
    try:
        out = subprocess.run(["schtasks.exe", "/Query", "/TN", TASK_NAME, "/FO", "CSV", "/NH"], capture_output=True,
                             text=True, timeout=10, creationflags=processes.NO_WINDOW)
    except Exception:  # noqa: BLE001
        return {"registered": None}
    if out.returncode != 0:
        return {"registered": False}
    parts = [p.strip('"') for p in out.stdout.strip().split('","')]
    return {"registered": True, "state": parts[-1].strip('"') if parts else None}


# --- HTTP -----------------------------------------------------------------------------------------------------

def make_handler(cc: ControlCenter):
    allowed_hosts = {f"127.0.0.1:{cc.port}", f"localhost:{cc.port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    class Handler(BaseHTTPRequestHandler):
        server_version = "MCP-Control-Center"
        sys_version = ""

        def log_message(self, fmt, *args):  # sin rutas con datos en logs
            return

        # utilidades
        def _send(self, status: int, payload, content_type="application/json; charset=utf-8", headers=None):
            body = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            for k, v in {**SECURITY_HEADERS, **(headers or {})}.items():
                self.send_header(k, v)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _cookie(self) -> str | None:
            for part in (self.headers.get("Cookie") or "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "cc_session":
                    return value
            return None

        def _check_host(self):
            if self.headers.get("Host") not in allowed_hosts:
                raise ApiError(421, "Host no permitido.")

        def _check_mutation(self, need_session=True):
            origin = self.headers.get("Origin")
            if origin is not None and origin not in allowed_origins:
                raise ApiError(403, "Origen no permitido.")
            site = self.headers.get("Sec-Fetch-Site")
            if site is not None and site not in ("same-origin", "none"):
                raise ApiError(403, "Solicitud entre sitios rechazada.")
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                raise ApiError(415, "Solo se acepta application/json.")
            if need_session:
                sess = cc.session(self._cookie())
                if not sess:
                    raise ApiError(401, "Sesión requerida.")
                if not hmac.compare_digest((self.headers.get("X-CSRF-Token") or "").encode(), sess["csrf"].encode()):
                    raise ApiError(403, "Token CSRF inválido.")

        def _drain(self):
            """Descarta el cuerpo no leído: en Windows, cerrar con datos pendientes corta la respuesta (RST)."""
            if getattr(self, "_body_read", False):
                return
            self._body_read = True
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return
            if 0 < length <= MAX_BODY:
                self.rfile.read(length)

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                raise ApiError(413, "Solicitud demasiado grande.")
            self._body_read = True
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                raise ApiError(400, "JSON inválido.") from None
            if not isinstance(data, dict):
                raise ApiError(400, "Se esperaba un objeto JSON.")
            return data

        def _dispatch(self, method: str):
            try:
                self._check_host()
                parts = urlsplit(self.path)
                path = parts.path
                if method == "GET" and path in STATIC_FILES:
                    name = STATIC_FILES[path]
                    ctype = STATIC_TYPES[Path(name).suffix]  # explícito: el registro de Windows puede mentir
                    return self._send(200, (STATIC / name).read_bytes(), f"{ctype}; charset=utf-8")
                if method == "GET" and (path == "/favicon.ico" or path.startswith("/brand/")):
                    name = brand.load_brand()["assets"]["favicon"] if path == "/favicon.ico" else path[len("/brand/"):]
                    asset = brand.asset_path(name)
                    if not asset:
                        raise ApiError(404, "No encontrado.")
                    return self._send(200, asset.read_bytes(), brand.ASSET_TYPES[asset.suffix.lower()],
                                      headers={"Cache-Control": "max-age=3600"})
                if method == "GET" and path == "/api/brand":
                    return self._send(200, brand.load_brand())  # identidad pública: sin datos de conectores
                if not path.startswith("/api/"):
                    raise ApiError(404, "No encontrado.")
                if method == "POST" and path == "/api/login":
                    self._check_mutation(need_session=False)
                    sid, csrf = cc.login(self._body().get("token"))
                    return self._send(200, {"csrf": csrf}, headers={
                        "Set-Cookie": f"cc_session={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}"})
                if method == "GET" and path == "/api/session":
                    sess = cc.session(self._cookie())
                    return self._send(200, {"authenticated": bool(sess), "csrf": sess["csrf"] if sess else None})
                if method == "GET":
                    if not cc.session(self._cookie()):
                        raise ApiError(401, "Sesión requerida.")
                    query = {k: v[0] for k, v in parse_qs(parts.query).items()}
                    return self._send(200, self._get(path, query))
                self._check_mutation()
                return self._send(200, self._post(method, path, self._body() if method == "POST" else {}))
            except ApiError as err:
                if method != "GET":
                    self._drain()
                return self._send(err.status, {"error": str(err), **err.extra})
            except Exception as err:  # noqa: BLE001
                log.error("Error interno del panel: %s", type(err).__name__)
                return self._send(500, {"error": "Error interno del panel. Revise los logs."})

        def _get(self, path, query):
            if path == "/api/status":
                return cc.status()
            if path == "/api/capabilities":
                return cc.capabilities()
            if path == "/api/config":
                cfg = cc.config()
                return {"config": cfg, "state_dir": str(config.state_dir()), "task_name": TASK_NAME}
            if path == "/api/credentials":
                return {"items": vaultmod.summary(cc.vault)}
            if path == "/api/databases":
                return cc.databases.view()
            if path == "/api/logs":
                try:
                    return {"items": processes.read_logs(query.get("source", "control_center"),
                                                         int(query.get("limit", 200)), cc.redactor)}
                except ValueError as err:
                    raise ApiError(400, str(err)) from None
            raise ApiError(404, "No encontrado.")

        def _post(self, method, path, body):
            if method == "POST" and path == "/api/config/validate":
                return cc.validate_change(body)[2]
            if method == "POST" and path == "/api/config/apply":
                return cc.apply_change(body)
            if method == "POST" and path.startswith("/api/process/chatgpt/"):
                action = path.rsplit("/", 1)[-1]
                try:
                    if action == "start":
                        return cc.chatgpt.start("panel")
                    if action == "stop":
                        if not body.get("confirm"):
                            raise ApiError(409, "Detener corta las conversaciones de ChatGPT en curso. Confirme.")
                        return cc.chatgpt.stop("panel")
                    if action == "restart":
                        if not body.get("confirm"):
                            raise ApiError(409, "Reiniciar corta las conversaciones y pierde aprobaciones pendientes. Confirme.")
                        return cc.chatgpt.restart("panel")
                except RuntimeError as err:
                    raise ApiError(409, str(err)) from None
                raise ApiError(404, "Acción desconocida.")
            if method == "POST" and path in ("/api/probe/chatgpt", "/api/probe/claude"):
                return cc.probe(path.rsplit("/", 1)[-1])
            if method == "POST" and path == "/api/check/azure":
                return processes.check_azure(cc.vault, body.get("client", "chatgpt"))
            if method == "POST" and path == "/api/credentials":
                name = body.get("name")
                try:
                    cc.vault.set(name, body.get("value"))
                except vaultmod.VaultError as err:
                    raise ApiError(400, str(err)) from None
                cc.refresh_redactor()
                log.info("Credencial %s actualizada desde el panel.", name)
                return {"items": vaultmod.summary(cc.vault)}
            if method == "DELETE" and path.startswith("/api/credentials/"):
                name = path.rsplit("/", 1)[-1]
                try:
                    deleted = cc.vault.delete(name)
                except vaultmod.VaultError as err:
                    raise ApiError(400, str(err)) from None
                log.info("Credencial %s eliminada desde el panel.", name)
                return {"deleted": deleted, "items": vaultmod.summary(cc.vault)}
            if path.startswith("/api/databases"):
                return self._databases(method, path, body)
            raise ApiError(404, "No encontrado.")

        def _databases(self, method, path, body):
            db = cc.databases
            try:
                if method == "POST" and path == "/api/databases/profile":
                    result = db.save_profile(body.get("profile"), body.get("confirm"), body.get("original_id"))
                    log.info("Perfil de base de datos guardado desde el panel.")
                    return result
                if method == "DELETE" and path.startswith("/api/databases/profile/"):
                    result = db.delete_profile(path.rsplit("/", 1)[-1])
                    log.info("Perfil de base de datos eliminado desde el panel.")
                    return result
                if method == "POST" and path == "/api/databases/default":
                    return db.set_default(body.get("id"))
                if method == "POST" and path == "/api/databases/password":
                    result = db.set_password(body.get("id"), body.get("value"))
                    log.info("Contraseña de perfil de base de datos actualizada desde el panel.")
                    return result
                if method == "DELETE" and path.startswith("/api/databases/password/"):
                    return db.delete_password(path.rsplit("/", 1)[-1])
                if method == "POST" and path == "/api/databases/tls-exception":
                    result = db.set_tls_exception(body.get("id"), body.get("exception"), body.get("confirm"),
                                                  body.get("certificate_b64"))
                    log.info("Excepción TLS activada desde el panel (perfil de base de datos).")
                    return result
                if method == "DELETE" and path.startswith("/api/databases/tls-exception/"):
                    result = db.delete_tls_exception(path.rsplit("/", 1)[-1])
                    log.info("Excepción TLS retirada desde el panel (perfil de base de datos).")
                    return result
                if method == "POST" and path == "/api/databases/test":
                    extra = {"BD_DB_PROFILES": str(db.path)} if db._path else {}
                    result = db.test(body.get("id"), str(config.PYTHON_EXE), str(config.PROJECT_ROOT),
                                     processes.base_env(extra))
                    log.info("Prueba de conexión de perfil de base de datos: %s.", "correcta" if result.get("ok")
                             else result.get("error_kind"))
                    return result
            except dbadmin.AdminError as err:
                raise ApiError(err.status, str(err)) from None
            raise ApiError(404, "No encontrado.")

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_DELETE(self):
            self._dispatch("DELETE")

    return Handler


def setup_logging(cc: ControlCenter):
    folder = config.state_dir() / "logs"
    folder.mkdir(parents=True, exist_ok=True)
    cfg = cc.config()
    handler = logging.handlers.RotatingFileHandler(folder / "control-center.log", maxBytes=cfg["log_max_kb"] * 1024,
                                                   backupCount=3, encoding="utf-8")
    handler.setFormatter(processes.JsonFormatter(cc.redactor))
    root = logging.getLogger("control_center")
    root.handlers[:] = [handler]
    root.setLevel(cfg["log_level"].upper())
    root.propagate = False


def serve(cc: ControlCenter, autostart: bool = False) -> int:
    setup_logging(cc)
    httpd = ThreadingHTTPServer(("127.0.0.1", cc.port), make_handler(cc))  # nunca otra interfaz
    httpd.daemon_threads = True
    log.info("Control Center %s escuchando en http://127.0.0.1:%s (autostart=%s).", VERSION, cc.port, autostart)
    if autostart:
        threading.Thread(target=cc.autostart, name="autostart", daemon=True).start()
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        log.info("Control Center detenido (los procesos MCP siguen en ejecución).")
    return 0
