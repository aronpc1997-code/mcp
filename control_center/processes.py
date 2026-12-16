"""Procesos: túnel de ChatGPT (lanzado por el panel), detección de Claude, verificaciones de salud y logs."""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

from . import config, vault as vaultmod

sys.path.insert(0, str(config.PROJECT_ROOT))
import azure_devops as azdo  # noqa: E402  (reutiliza la redacción de secretos del MCP)

log = logging.getLogger("control_center")
NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
NEW_GROUP = 0x00000200 if sys.platform == "win32" else 0
CHECK_TIMEOUT = 90
HEALTH_WAIT_SECONDS = 45

# Validaciones previas que hace start-mcp.ps1, por capacidad (mismos scripts, mismos argumentos).
PREFLIGHT = config.CONNECTOR.preflight


# --- utilidades -----------------------------------------------------------------------------------------------

class Redactor:
    def __init__(self, secrets: list[str] | None = None):
        self.secrets = [s for s in (secrets or []) if s and len(s) >= 6]

    def __call__(self, text: str) -> str:
        text = str(text)
        for secret in self.secrets:
            text = text.replace(secret, azdo.REDACTED)
        return azdo.redact_secrets(text)[0]


def classify_failure(output: str) -> tuple[str, bool]:
    """(mensaje para el operador, reintentable)."""
    low = output.lower()
    if "(authentication)" in low or "401" in low:
        return "Credencial rechazada o expirada: actualícela en Credenciales.", False
    if "(authorization)" in low or "403" in low:
        return "La credencial no tiene los permisos (alcances) que requiere la capacidad.", False
    if "(configuration)" in low:
        return "Configuración o política inválida.", False
    if "(upstream)" in low or "(rate_limited)" in low or "timed out" in low or "urlopen" in low or "getaddrinfo" in low:
        return "Azure DevOps no disponible o sin red; se puede reintentar.", True
    return "La validación falló.", False


def base_env(extra: dict[str, str]) -> dict[str, str]:
    """Entorno heredado sin secretos ni variables de capacidades, más lo indicado."""
    env = {k: v for k, v in os.environ.items()
           if k not in vaultmod.SECRET_ENV and k not in config.FLAG_VARS and not k.startswith("MCP_CC_")}
    env.update(extra)
    return env


def run_python(args: list[str], env: dict, timeout: int = CHECK_TIMEOUT, stdin: str | None = None):
    return subprocess.run([str(config.PYTHON_EXE), *args], cwd=str(config.PROJECT_ROOT), env=env, input=stdin,
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                          creationflags=NO_WINDOW)


def http_get(url: str, timeout: float = 2.0) -> tuple[int | None, str]:
    if not url.startswith("http://127.0.0.1:"):
        return None, "URL no local"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 - solo loopback
            return resp.status, resp.read(2048).decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, ""
    except Exception as err:  # noqa: BLE001
        return None, type(err).__name__


# --- inspección de procesos -----------------------------------------------------------------------------------

_PS_LIST = ("Get-CimInstance Win32_Process -Filter \"Name='tunnel-client.exe' OR Name='python.exe' OR "
            "Name='pythonw.exe'\" | Select-Object ProcessId,ParentProcessId,Name,CommandLine,"
            "@{n='Created';e={$_.CreationDate.ToString('o')}} | ConvertTo-Json -Compress")


class ProcessInspector:
    """Lista procesos relevantes. La línea de comandos solo se usa para clasificar; no se expone."""

    def __init__(self, ttl: float = 3.0):
        self.ttl, self._cache, self._at = ttl, [], 0.0
        self._lock = threading.Lock()

    def raw(self) -> list[dict]:
        out = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _PS_LIST],
                             capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
                             creationflags=NO_WINDOW)
        data = json.loads(out.stdout or "[]")
        return data if isinstance(data, list) else [data]

    def list(self) -> list[dict]:
        with self._lock:
            if time.monotonic() - self._at > self.ttl:
                root = str(config.PROJECT_ROOT).lower().replace("\\", "/")
                items = []
                for p in self.raw():
                    cmd = (p.get("CommandLine") or "").lower().replace("\\", "/")
                    role = None
                    if p.get("Name", "").lower() == "tunnel-client.exe":
                        m = re.search(r"--profile\s+(\S+)", cmd)
                        role, extra = "tunnel", (m.group(1).strip('"') if m else "")
                    elif "claude_launcher.py" in cmd:
                        role, extra = "claude", ""
                    elif "server.py" in cmd and root in cmd:
                        role, extra = "server", ""
                    elif "control_center" in cmd and "serve" in cmd:
                        role, extra = "control_center", ""
                    if role:
                        items.append({"pid": p["ProcessId"], "ppid": p["ParentProcessId"], "role": role,
                                      "profile": extra, "created": p.get("Created")})
                self._cache, self._at = items, time.monotonic()
            return list(self._cache)

    def invalidate(self):
        self._at = 0.0


def descendants(procs: list[dict], pid: int) -> list[dict]:
    out, frontier = [], {pid}
    while frontier:
        children = [p for p in procs if p["ppid"] in frontier and p not in out]
        out += children
        frontier = {p["pid"] for p in children}
    return out


# --- ChatGPT (túnel) ------------------------------------------------------------------------------------------

class ChatGPTManager:
    def __init__(self, vault, inspector: ProcessInspector, cfg_provider, popen=subprocess.Popen,
                 runner=run_python, killer=None):
        self.vault, self.inspector, self.cfg = vault, inspector, cfg_provider
        self.popen, self.runner = popen, runner
        self.killer = killer or self._taskkill
        self.lock = threading.Lock()
        self.dir = config.state_dir() / "chatgpt"
        self.busy: str | None = None

    # rutas
    @property
    def launch_file(self): return self.dir / "launch.json"
    @property
    def url_file(self): return self.dir / "health.url"
    @property
    def pid_file(self): return self.dir / "tunnel.pid"
    @property
    def log_file(self): return self.dir / "tunnel.log"
    @property
    def err_file(self): return self.dir / "tunnel-stderr.log"
    @property
    def state_file(self): return self.dir / "state.json"

    def _state(self) -> dict:
        try:
            return json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _save_state(self, **changes):
        self.dir.mkdir(parents=True, exist_ok=True)
        state = {**self._state(), **changes}
        self.state_file.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")

    def _launch(self) -> dict:
        try:
            return json.loads(self.launch_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _tunnels(self, procs) -> list[dict]:
        profile = self.cfg()["tunnel"]["profile"].lower()
        return [p for p in procs if p["role"] == "tunnel" and p["profile"] == profile]

    def _ours(self, procs) -> dict | None:
        launch = self._launch()
        for p in self._tunnels(procs):
            if launch.get("pid") == p["pid"] and launch.get("created") == p["created"]:
                return p
        return None

    def status(self) -> dict:
        procs = self.inspector.list()
        tunnels, ours = self._tunnels(procs), self._ours(procs)
        state = self._state()
        out = {"busy": self.busy, "last_start": state.get("last_start"), "last_stop": state.get("last_stop"),
               "last_error": state.get("last_error"), "capabilities": self._launch().get("capabilities")}
        if not tunnels:
            return {**out, "state": "detenido", "pid": None, "managed": False, "process": False,
                    "local": False, "connected": False}
        proc = ours or tunnels[0]
        server = [p for p in descendants(procs, proc["pid"]) if p["role"] == "server"]
        out.update(pid=proc["pid"], managed=bool(ours), process=True, server_pids=[p["pid"] for p in server],
                   external_pids=[p["pid"] for p in tunnels if not ours or p["pid"] != ours["pid"]])
        healthz = readyz = None
        url = self.url_file.read_text(encoding="utf-8").strip() if ours and self.url_file.exists() else ""
        if url:
            healthz = http_get(url.rstrip("/") + "/healthz")[0]
            readyz = http_get(url.rstrip("/") + "/readyz")[0]
        local = healthz == 200 and bool(server)
        connected = local and readyz == 200
        if not ours:
            label = "externo"  # túnel iniciado fuera del panel (p. ej. start-mcp.ps1): solo lectura de estado
        else:
            label = "conectado" if connected else ("disponible_local" if local else "proceso_iniciado")
        return {**out, "state": label, "local": local, "connected": connected, "healthz": healthz, "readyz": readyz}

    # --- arranque

    def preflight(self, caps: list[str], env: dict) -> tuple[bool, str, bool]:
        redact = Redactor(list(env.values()))
        for cap, args, ok_codes in PREFLIGHT:
            if cap and cap not in caps and not (cap == "wiki" and "wiki_write" in caps):
                continue
            if cap == "wiki" and "wiki_write" in caps:
                args = args + ["--write"]
            try:
                result = self.runner(args, env)
            except subprocess.TimeoutExpired:
                return False, f"{args[0]}: sin respuesta en {CHECK_TIMEOUT} s.", True
            if result.returncode not in ok_codes:
                text = redact((result.stderr or "") + (result.stdout or ""))
                message, retry = classify_failure(text)
                detail = text.strip().splitlines()[-1][:300] if text.strip() else ""
                log.warning("Validación previa fallida: %s (%s) %s", args[0], result.returncode, detail)
                return False, f"{args[0]}: {message}", retry
        return True, "", False

    def start(self, reason: str = "manual") -> dict:
        if not self.lock.acquire(blocking=False):
            raise RuntimeError("Ya hay una operación en curso sobre ChatGPT.")
        self.busy = "iniciando"
        try:
            return self._start(reason)
        except Exception as err:
            self._save_state(last_error={"at": _now(), "message": str(err)})
            log.error("Arranque de ChatGPT fallido: %s", err)
            raise
        finally:
            self.busy = None
            self.lock.release()

    def _start(self, reason: str) -> dict:
        cfg = self.cfg()
        self.inspector.invalidate()
        procs = self.inspector.list()
        running = self._tunnels(procs)
        if running:
            raise RuntimeError(f"Ya existe un túnel con el perfil {cfg['tunnel']['profile']} "
                               f"(PID {', '.join(str(p['pid']) for p in running)}). No se inicia otro.")
        caps = config.enabled(cfg, "chatgpt")
        unconfirmed = [k for k in caps if not cfg["confirmations"]["chatgpt"].get(k)]
        if unconfirmed:
            raise RuntimeError("Faltan confirmaciones escritas para: " +
                               ", ".join(config.CAP_BY_KEY[k]["label"] for k in unconfirmed))
        deps = config.dependency_report(caps)
        if deps["errors"]:
            raise RuntimeError("; ".join(deps["errors"]))
        tunnel = Path(cfg["tunnel"]["path"])
        profile_file = Path(os.environ.get("APPDATA", "")) / "tunnel-client" / f"{cfg['tunnel']['profile']}.yaml"
        if not tunnel.is_file():
            raise RuntimeError(f"No se encontró tunnel-client.exe en {tunnel}.")
        if not profile_file.is_file() or not re.search(r'api_key:\s*"?env:CONTROL_PLANE_API_KEY"?',
                                                        profile_file.read_text(encoding="utf-8")):
            raise RuntimeError("El perfil del túnel no existe o no referencia env:CONTROL_PLANE_API_KEY.")
        secrets, missing = vaultmod.secrets_for(self.vault, "chatgpt", config.required_credentials("chatgpt", caps))
        if missing:
            raise RuntimeError("Faltan credenciales: " + ", ".join(missing))
        env = base_env({**config.flag_env(caps), **secrets})
        ok, message, retry = self.preflight(caps, env)
        if not ok:
            err = RuntimeError(message)
            err.retryable = retry
            raise err
        self.dir.mkdir(parents=True, exist_ok=True)
        for f in (self.url_file, self.pid_file):
            f.unlink(missing_ok=True)
        args = [str(tunnel), "run", "--profile", cfg["tunnel"]["profile"],
                "--health.listen-addr", "127.0.0.1:0", "--health.url-file", str(self.url_file),
                "--pid.file", str(self.pid_file), "--log.file", str(self.log_file)]
        _trim(self.log_file, cfg["log_max_kb"])
        with open(self.err_file, "ab") as err_out:
            proc = self.popen(args, cwd=str(config.PROJECT_ROOT), env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=err_out, creationflags=NO_WINDOW | NEW_GROUP)
        created = None
        for _ in range(20):
            self.inspector.invalidate()
            match = [p for p in self.inspector.list() if p["pid"] == proc.pid]
            if match:
                created = match[0]["created"]
                break
            time.sleep(0.5)
        launch = {"pid": proc.pid, "created": created, "started_at": _now(), "reason": reason, "capabilities": caps}
        self.launch_file.write_text(json.dumps(launch, indent=2), encoding="utf-8")
        self._save_state(last_start=launch["started_at"], last_error=None)
        log.info("Túnel de ChatGPT iniciado (PID %s, motivo %s, capacidades %s).", proc.pid, reason, ",".join(caps))
        return self.wait_healthy(HEALTH_WAIT_SECONDS)

    def wait_healthy(self, seconds: float) -> dict:
        deadline = time.monotonic() + seconds
        status = {}
        while time.monotonic() < deadline:
            self.inspector.invalidate()
            status = self.status()
            if not status.get("process"):
                break
            if status.get("local"):
                return status
            time.sleep(1.5)
        return status

    # --- parada

    def _taskkill(self, pid: int):
        subprocess.run(["taskkill.exe", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=30,
                       creationflags=NO_WINDOW)

    def stop(self, reason: str = "manual") -> dict:
        if not self.lock.acquire(blocking=False):
            raise RuntimeError("Ya hay una operación en curso sobre ChatGPT.")
        self.busy = "deteniendo"
        try:
            self.inspector.invalidate()
            procs = self.inspector.list()
            ours = self._ours(procs)
            if not ours:
                if self._tunnels(procs):
                    raise RuntimeError("El túnel en ejecución no lo inició el panel (p. ej. start-mcp.ps1). "
                                       "Ciérrelo desde su ventana; el panel no termina procesos ajenos.")
                return self.status()
            self.killer(ours["pid"])
            for _ in range(20):
                self.inspector.invalidate()
                if not self._ours(self.inspector.list()):
                    break
                time.sleep(0.5)
            self._save_state(last_stop=_now())
            log.info("Túnel de ChatGPT detenido (PID %s, motivo %s).", ours["pid"], reason)
            return self.status()
        finally:
            self.busy = None
            self.lock.release()

    def restart(self, reason: str = "manual") -> dict:
        self.stop(reason)
        return self.start(reason)


# --- Claude ---------------------------------------------------------------------------------------------------

def claude_status(inspector: ProcessInspector) -> dict:
    procs = inspector.list()
    launchers = [p for p in procs if p["role"] == "claude"]
    roots = [p for p in launchers if p["ppid"] not in {q["pid"] for q in launchers}]
    caps = config.claude_caps_from_mcp_json()
    return {"state": "proceso_detectado" if roots else "sin_proceso", "pids": [p["pid"] for p in roots],
            "started": [p["created"] for p in roots], "configured_capabilities": caps,
            "note": "Claude Code inicia y detiene este proceso por stdio; el panel solo lo observa."}


# --- verificaciones -------------------------------------------------------------------------------------------

def probe_session(env: dict, msgs: list[dict], timeout: float = 60) -> SimpleNamespace:
    """Sesión stdio real: envía los mensajes y mantiene stdin abierto hasta recibir la respuesta id 3.

    (Si stdin se cierra de inmediato, el servidor termina antes de responder las llamadas a herramientas.)
    """
    proc = subprocess.Popen([str(config.PYTHON_EXE), str(config.SERVER_PY)], cwd=str(config.PROJECT_ROOT), env=env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            encoding="utf-8", errors="replace", creationflags=NO_WINDOW)
    lines, errors, done = [], [], threading.Event()

    def read_out():
        for line in proc.stdout:
            lines.append(line)
            if '"id":3' in line.replace(" ", ""):
                done.set()
        done.set()

    def read_err():
        errors.append(proc.stderr.read())

    threading.Thread(target=read_out, daemon=True).start()
    threading.Thread(target=read_err, daemon=True).start()
    try:
        proc.stdin.write("".join(json.dumps(m) + "\n" for m in msgs))
        proc.stdin.flush()
        timed_out = not done.wait(timeout)
    finally:
        try:
            proc.stdin.close()
            proc.wait(10)
        except Exception:  # noqa: BLE001
            proc.kill()
    if timed_out:
        raise subprocess.TimeoutExpired("server.py", timeout)
    time.sleep(0.1)
    return SimpleNamespace(returncode=proc.returncode, stdout="".join(lines), stderr="".join(errors))


def probe_server(env: dict, runner=probe_session) -> dict:
    """Arranca un servidor de prueba con la configuración dada y llama health_check (sin red)."""
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "cc", "version": "0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "health_check", "arguments": {}}}]
    try:
        result = runner(env, msgs)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "El servidor no respondió en 60 s."}
    replies = {}
    for line in (result.stdout or "").splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if "id" in msg:
            replies[msg["id"]] = msg
    if 3 not in replies or "result" not in replies[3]:
        detail = Redactor(list(env.values()))((result.stderr or "")[-300:])
        return {"ok": False, "error": "El servidor no respondió a health_check.", "detail": detail}
    res = replies[3]["result"]
    health = res.get("structuredContent")
    if isinstance(health, dict) and "result" in health and isinstance(health["result"], dict):
        health = health["result"]
    if not isinstance(health, dict):
        try:
            health = json.loads(res["content"][0]["text"])
        except (KeyError, IndexError, ValueError, TypeError):
            health = {}
    tools = [t["name"] for t in replies.get(2, {}).get("result", {}).get("tools", [])]
    effective = {}
    for key, (field, expected) in config.EFFECTIVE_FIELD.items():
        effective[key] = health.get(field) == expected
    return {"ok": True, "version": health.get("version") or replies[1]["result"]["serverInfo"].get("version"),
            "tools": len(tools), "effective": effective,
            "reasons": {k: health.get(f) for k, f in (("boards_write", "boards_write_unavailable_reasons"),
                                                       ("wiki_write", "wiki_write_unavailable_reasons"),
                                                       ("devops_write", "devops_write_unavailable_reasons"))
                        if health.get(f)}}


def check_azure(vault, client: str = "chatgpt", runner=run_python) -> dict:
    secrets, missing = vaultmod.secrets_for(vault, client, ["AZURE_DEVOPS_PAT"])
    if missing:
        return {"ok": False, "message": "No hay PAT guardado."}
    env = base_env(secrets)
    try:
        result = runner(list(config.CONNECTOR.auth_check), env)
    except subprocess.TimeoutExpired:
        return {"ok": False, "message": "Azure DevOps no respondió a tiempo.", "retryable": True}
    if result.returncode in (0, 3):
        return {"ok": True, "message": "Azure DevOps respondió y aceptó el PAT (solo metadatos)."}
    text = Redactor(list(secrets.values()))((result.stderr or "") + (result.stdout or ""))
    message, retry = classify_failure(text)
    return {"ok": False, "message": message, "retryable": retry}


# --- logs -----------------------------------------------------------------------------------------------------

class JsonFormatter(logging.Formatter):
    def __init__(self, redactor: Redactor):
        super().__init__()
        self.redactor = redactor

    def format(self, record):
        return json.dumps({"ts": datetime.fromtimestamp(record.created).isoformat(timespec="seconds"),
                           "level": record.levelname.lower(), "component": record.name.split(".")[-1],
                           "message": self.redactor(record.getMessage())}, ensure_ascii=False)


def read_logs(source: str, limit: int, redactor: Redactor) -> list[dict]:
    limit = max(1, min(int(limit), 1000))
    base = config.state_dir()
    files = {"control_center": [base / "logs" / "control-center.log"],
             "chatgpt": [base / "chatgpt" / "tunnel.log", base / "chatgpt" / "tunnel-stderr.log"]}.get(source)
    if files is None:
        raise ValueError("Origen de logs desconocido.")
    entries = []
    for path in files:
        for line in _tail(path, limit):
            entries.append(_parse_line(line, source, redactor))
    entries.sort(key=lambda e: e["ts"] or "", reverse=True)
    return entries[:limit]


def _parse_line(line: str, source: str, redactor: Redactor) -> dict:
    try:
        data = json.loads(line)
        if not isinstance(data, dict):
            raise ValueError
    except ValueError:
        data = {"message": line}
    level = str(data.get("level") or data.get("lvl") or "info").lower()
    message = data.get("message") or data.get("msg") or ""
    extra = {k: v for k, v in data.items() if k not in ("ts", "time", "level", "lvl", "message", "msg", "component")
             and isinstance(v, (str, int, float, bool))}
    if extra and source == "chatgpt":
        message += " " + " ".join(f"{k}={v}" for k, v in list(extra.items())[:6])
    return {"ts": data.get("ts") or data.get("time"), "level": level,
            "component": data.get("component") or ("tunnel" if source == "chatgpt" else "control_center"),
            "message": redactor(message)[:1000], "error": level in ("error", "fatal", "critical")}


def _tail(path: Path, lines: int) -> list[str]:
    if not path.exists():
        return []
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        fh.seek(max(0, size - 512 * 1024))
        data = fh.read().decode("utf-8", "replace")
    return [line for line in data.splitlines() if line.strip()][-lines:]


def _trim(path: Path, max_kb: int):
    """Rota el log del túnel antes de cada arranque si supera el tamaño configurado."""
    if path.exists() and path.stat().st_size > max_kb * 1024:
        old = path.with_suffix(".log.1")
        old.unlink(missing_ok=True)
        path.rename(old)


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")
