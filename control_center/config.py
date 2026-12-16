"""Catálogo de capacidades, preferencias (sin secretos), validación y copias de seguridad."""
from __future__ import annotations

import copy
import json
import os
import shutil
from datetime import datetime
from pathlib import Path

from .connectors import ACTIVE as CONNECTOR

# Atajos al conector activo (MCP-LOCAL-AZUREBG). El núcleo no define capacidades propias.
PROJECT_ROOT = CONNECTOR.project_root
PYTHON_EXE = CONNECTOR.python_exe
PYTHONW_EXE = PYTHON_EXE.with_name("pythonw.exe")
SERVER_PY = CONNECTOR.server_script
MCP_JSON = CONNECTOR.claude_config
CLAUDE_SERVER_NAME = CONNECTOR.claude_server_name
DEFAULT_PORT = 4321
MAX_BACKUPS = 20
CLIENTS = ("chatgpt", "claude")


def state_dir() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / CONNECTOR.credential_namespace / "control-center"
    return Path(os.environ.get("MCP_CC_STATE_DIR") or base)


CAPABILITIES: list[dict] = CONNECTOR.capabilities
CAP_BY_KEY = {c["key"]: c for c in CAPABILITIES}
# Variables que el panel controla: se eliminan del entorno heredado antes de aplicar el perfil.
FLAG_VARS = sorted({v for c in CAPABILITIES for v in c["env"]} | set(CONNECTOR.never_set_env))
EFFECTIVE_FIELD = CONNECTOR.effective_field
CURRENT_CHATGPT = list(CONNECTOR.default_capabilities.get("chatgpt", []))
CURRENT_CLAUDE = list(CONNECTOR.default_capabilities.get("claude", []))


class ConfigError(ValueError):
    pass


def default_config() -> dict:
    return {
        "version": 1,
        "port": DEFAULT_PORT,
        "log_level": "info",
        "log_max_kb": 1024,
        "tunnel": dict(CONNECTOR.tunnel_default),
        "autostart": {"chatgpt": False, "retries": 5, "retry_seconds": 60},
        "profiles": {
            "chatgpt": {"capabilities": {k: k in CURRENT_CHATGPT for k in CAP_BY_KEY}},
            "claude": {"capabilities": {k: k in CURRENT_CLAUDE for k in CAP_BY_KEY}},
        },
        # {cliente: {capacidad: fecha ISO}}: frase escrita confirmada por el operador en el panel.
        "confirmations": {"chatgpt": {}, "claude": {}},
    }


def config_path() -> Path:
    return state_dir() / "config.json"


def validate(cfg: dict) -> dict:
    """Devuelve una copia normalizada o lanza ConfigError. Nunca acepta secretos ni claves desconocidas."""
    if not isinstance(cfg, dict):
        raise ConfigError("La configuración debe ser un objeto.")
    base = default_config()
    out = copy.deepcopy(base)
    port = cfg.get("port", base["port"])
    if not isinstance(port, int) or not 1024 <= port <= 65535:
        raise ConfigError("El puerto debe ser un entero entre 1024 y 65535.")
    out["port"] = port
    level = cfg.get("log_level", "info")
    if level not in ("debug", "info", "warning", "error"):
        raise ConfigError("Nivel de log no válido.")
    out["log_level"] = level
    max_kb = cfg.get("log_max_kb", base["log_max_kb"])
    if not isinstance(max_kb, int) or not 64 <= max_kb <= 51200:
        raise ConfigError("log_max_kb debe estar entre 64 y 51200.")
    out["log_max_kb"] = max_kb
    tunnel = cfg.get("tunnel", {})
    if not isinstance(tunnel, dict):
        raise ConfigError("tunnel debe ser un objeto.")
    path = str(tunnel.get("path", base["tunnel"]["path"]))
    if not path.lower().endswith("tunnel-client.exe"):
        raise ConfigError("La ruta del túnel debe apuntar a tunnel-client.exe.")
    profile = str(tunnel.get("profile", base["tunnel"]["profile"]))
    if not profile.replace("-", "").replace("_", "").isalnum():
        raise ConfigError("Nombre de perfil del túnel no válido.")
    out["tunnel"] = {"path": path, "profile": profile}
    auto = cfg.get("autostart", {})
    if not isinstance(auto, dict):
        raise ConfigError("autostart debe ser un objeto.")
    retries = auto.get("retries", 5)
    seconds = auto.get("retry_seconds", 60)
    if not isinstance(retries, int) or not 0 <= retries <= 20 or not isinstance(seconds, int) or not 10 <= seconds <= 600:
        raise ConfigError("Reintentos de arranque fuera de rango.")
    out["autostart"] = {"chatgpt": bool(auto.get("chatgpt", False)), "retries": retries, "retry_seconds": seconds}
    profiles = cfg.get("profiles", {})
    for client in CLIENTS:
        caps = (profiles.get(client) or {}).get("capabilities", base["profiles"][client]["capabilities"])
        if not isinstance(caps, dict) or set(caps) - set(CAP_BY_KEY):
            raise ConfigError(f"Capacidades desconocidas en el perfil {client}.")
        out["profiles"][client]["capabilities"] = {k: bool(caps.get(k, False)) for k in CAP_BY_KEY}
    conf = cfg.get("confirmations", {})
    for client in CLIENTS:
        entries = (conf.get(client) or {}) if isinstance(conf, dict) else {}
        out["confirmations"][client] = {k: str(v) for k, v in entries.items() if k in CAP_BY_KEY}
    return out


def load() -> dict:
    path = config_path()
    if not path.exists():
        return default_config()
    return validate(json.loads(path.read_text(encoding="utf-8")))


def save(cfg: dict) -> Path | None:
    """Guarda la configuración validada; antes copia la anterior a backups/. Devuelve la copia creada."""
    cfg = validate(cfg)
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    backup = None
    if path.exists():
        backup = backup_file(path, "config")
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)
    return backup


def backups_dir() -> Path:
    return state_dir() / "backups"


def backup_file(path: Path, prefix: str) -> Path:
    folder = backups_dir()
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    target = folder / f"{prefix}-{stamp}{path.suffix}"
    shutil.copy2(path, target)
    old = sorted(folder.glob(f"{prefix}-*{path.suffix}"))
    for extra in old[:-MAX_BACKUPS]:
        extra.unlink(missing_ok=True)
    return target


def latest_backup(prefix: str = "config") -> Path | None:
    files = sorted(backups_dir().glob(f"{prefix}-*.json"))
    return files[-1] if files else None


def restore(backup: Path) -> dict:
    cfg = validate(json.loads(backup.read_text(encoding="utf-8")))
    path = config_path()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)
    return cfg


def enabled(cfg: dict, client: str) -> list[str]:
    return [k for k, v in cfg["profiles"][client]["capabilities"].items() if v]


def flag_env(caps: list[str]) -> dict[str, str]:
    """Variables de capacidades (valor "1"). Las de connector.never_set_env nunca se definen."""
    env = {}
    for key in caps:
        for var in CAP_BY_KEY[key]["env"]:
            env[var] = "1"
    for var in CONNECTOR.never_set_env:
        env.pop(var, None)
    return env


def required_credentials(client: str, caps: list[str]) -> list[str]:
    return CONNECTOR.required_credentials(client, caps)


def required_scopes(caps: list[str]) -> list[str]:
    scopes = list(CONNECTOR.base_scopes)
    for key in caps:
        scopes += [s for s in CAP_BY_KEY[key]["scopes"] if s not in scopes]
    return scopes


def dependency_report(caps: list[str]) -> dict:
    """Errores bloqueantes y avisos de dependencias entre capacidades."""
    errors, warnings = [], []
    for key in caps:
        for name in CAP_BY_KEY[key]["files"]:
            if not (PROJECT_ROOT / name).exists():
                errors.append(f"{CAP_BY_KEY[key]['label']}: falta {name}.")
    warnings += CONNECTOR.dependency_warnings(caps)
    if any(CAP_BY_KEY[k].get("approval") for k in caps):
        warnings.append("Las escrituras requieren el diálogo local de aprobación: el MCP debe correr en la sesión "
                        "interactiva de Windows del operador.")
    return {"errors": errors, "warnings": warnings}


def diff(old: dict, new: dict) -> dict:
    """Cambios por cliente y si requieren reinicio; capacidades nuevas que exigen frase escrita."""
    out = {}
    for client in CLIENTS:
        before, after = set(enabled(old, client)), set(enabled(new, client))
        added, removed = sorted(after - before), sorted(before - after)
        out[client] = {"added": added, "removed": removed, "restart": bool(added or removed),
                       "needs_phrase": [k for k in sorted(after) if not new["confirmations"][client].get(k)]}
    out["port_changed"] = old["port"] != new["port"]
    out["tunnel_changed"] = old["tunnel"] != new["tunnel"]
    return out


def check_phrases(new: dict, client: str, phrases: dict, required: list[str] | None = None) -> list[str]:
    """Registra las frases escritas correctas (exactas, como en start-mcp.ps1).

    Devuelve las capacidades de `required` (por defecto, todas las habilitadas) que siguen sin confirmar.
    """
    missing = []
    required = enabled(new, client) if required is None else required
    for key in enabled(new, client):
        if new["confirmations"][client].get(key):
            continue
        if phrases.get(key) == CAP_BY_KEY[key]["phrase"]:
            new["confirmations"][client][key] = datetime.now().isoformat(timespec="seconds")
        elif key in required:
            missing.append(key)
    for key in list(new["confirmations"][client]):
        if not new["profiles"][client]["capabilities"].get(key):
            del new["confirmations"][client][key]  # al deshabilitar se pierde la confirmación
    return missing


# --- Claude (.mcp.json) -------------------------------------------------------------------------------------

def read_mcp_json(path: Path | None = None) -> dict:
    return json.loads((path or MCP_JSON).read_text(encoding="utf-8"))


def claude_caps_from_mcp_json(path: Path | None = None) -> list[str]:
    try:
        env = read_mcp_json(path)["mcpServers"][CLAUDE_SERVER_NAME].get("env", {})
    except (OSError, KeyError, ValueError):
        return []
    return [c["key"] for c in CAPABILITIES if all(env.get(v) == "1" for v in c["env"])]


def write_claude_caps(caps: list[str], path: Path | None = None) -> Path:
    """Reescribe solo el bloque env de azurebg-local en .mcp.json (con copia previa). Sin secretos."""
    path = path or MCP_JSON
    data = read_mcp_json(path)
    server = data["mcpServers"][CLAUDE_SERVER_NAME]
    env = {k: v for k, v in server.get("env", {}).items() if k not in FLAG_VARS}
    env.update(flag_env(caps))
    server["env"] = env
    backup = backup_file(path, "mcp")
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return backup
