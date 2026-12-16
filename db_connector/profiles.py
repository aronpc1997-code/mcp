"""Perfiles de conexión a bases de datos. Sin secretos: la contraseña vive en el Administrador de credenciales.

El archivo lo escribe el panel (127.0.0.1:4321) y el MCP lo relee en cada llamada, de modo que activar, desactivar o
cambiar un perfil no exige reiniciar. Validación fail-closed: un valor desconocido invalida el documento completo.
Reglas fijas (no configurables):
- Cifrado TLS con validación de certificado: no existen claves para desactivarlo; si aparecen, se rechaza.
- PROD solo admite el nivel 'metadata' en esta versión (datos de producción requieren aprobación de Seguridad).
- Bases y esquemas explícitos, sin comodines.
"""
from __future__ import annotations

import json
import os
import re
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import sql_metadata as sqlmeta
from azure_devops import ConfigurationError, InvalidParameterError, NotFoundError

from . import query as dbq

PROFILES_ENV = "BD_DB_PROFILES"  # solo pruebas: ruta alternativa del archivo
ENGINES = ("sqlserver",)
ENVIRONMENTS = ("DEV", "CERT", "PROD")
TIERS = ("metadata", "named_queries", "structured_query")
TIERS_BY_ENV = {"DEV": TIERS, "CERT": TIERS, "PROD": ("metadata",)}
AUTH_MODES = sqlmeta.AUTH_MODES
PARAM_TYPES = ("int", "decimal", "string", "date", "bool")
# Claves que nunca se aceptan: desactivar TLS, fijar certificados sin aprobación o guardar secretos en el archivo.
FORBIDDEN_KEYS = {"trust_server_certificate", "trustservercertificate", "encrypt", "server_certificate",
                  "password", "pwd", "secret", "connection_string", "connectionstring"}
PROFILE_KEYS = {"id", "name", "engine", "environment", "host", "port", "instance", "databases", "schemas",
                "authentication", "user", "tls", "enabled", "tiers", "objects", "blocked_columns", "named_queries",
                "limits", "description"}
LIMITS = {  # clave: (por defecto, mínimo, máximo)
    "login_timeout_seconds": (10, 1, 60),
    "query_timeout_seconds": (20, 1, 120),
    "lock_timeout_ms": (5000, 100, 30000),
    "max_rows": (50, 1, 200),
    "max_cell_chars": (500, 50, 4000),
    "max_response_kb": (256, 16, 1024),
    "queries_per_minute": (30, 1, 120),
}
# Excepción TLS por perfil (deshabilitada por defecto). Encrypt=yes se mantiene en todos los modos.
TLS_EXCEPTION_RULES = {"trust_server_certificate": {"envs": ("DEV",), "max_days": 7},
                       "pinned": {"envs": ("DEV", "CERT"), "max_days": 30}}
TLS_EXCEPTION_KEYS = {"mode", "pinned_sha256", "reason", "approval_reference", "approved_by_role", "approved_at",
                      "expires_at"}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _./#:\-]{2,79}$")
MAX_PROFILES = 50
MAX_OBJECTS = 200
MAX_NAMED = 50
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{0,40}$")
_QNAME_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{0,60}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")
_INSTANCE_RE = re.compile(r"^[A-Za-z0-9_$\-]{1,64}$")
_USER_RE = re.compile(r"^[A-Za-z0-9_.\-\\@]{1,128}$")
_IDENT_RE = sqlmeta._IDENT_RE


def profiles_path() -> Path:
    override = os.environ.get(PROFILES_ENV)
    if override:
        return Path(override)
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "BlueDemon" / "databases" / "profiles.json"


def state_dir() -> Path:
    return profiles_path().parent


def _err(msg: str) -> ConfigurationError:
    return ConfigurationError(f"Perfiles de bases de datos: {msg}")


def _idents(value: Any, label: str, pid: str, required: bool = True) -> tuple[str, ...]:
    if value is None:
        value = []
    if not isinstance(value, list) or len(value) > MAX_OBJECTS:
        raise _err(f"{label} inválido en {pid}.")
    out = []
    for v in value:
        if not isinstance(v, str) or "*" in v or not _IDENT_RE.fullmatch(v.strip()):
            raise _err(f"{label} en {pid}: valores explícitos, sin comodines.")
        if v.strip().casefold() not in {o.casefold() for o in out}:
            out.append(v.strip())
    if required and not out:
        raise _err(f"{label} es obligatorio en {pid}.")
    return tuple(out)


def _forbidden(obj: Any, pid: str) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).casefold() in FORBIDDEN_KEYS:
                if str(k).casefold() in ("trust_server_certificate", "trustservercertificate", "encrypt"):
                    raise _err(f"{pid}: el cifrado con validación de certificado no se puede desactivar.")
                if str(k).casefold() == "server_certificate":
                    raise _err(f"{pid}: fijar el certificado requiere aprobación de Seguridad; no disponible.")
                raise _err(f"{pid}: las contraseñas y cadenas de conexión no se guardan en el perfil.")
            _forbidden(v, pid)
    elif isinstance(obj, list):
        for v in obj:
            _forbidden(v, pid)


def _limits(raw: Any, pid: str) -> dict:
    raw = raw or {}
    if not isinstance(raw, dict) or set(raw) - set(LIMITS):
        raise _err(f"limits inválido en {pid}.")
    out = {}
    for key, (default, low, high) in LIMITS.items():
        value = raw.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise _err(f"{pid}: limits.{key} debe estar entre {low} y {high}.")
        out[key] = value
    return out


def _named_queries(raw: Any, pid: str, databases: tuple[str, ...]) -> tuple[dict, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > MAX_NAMED:
        raise _err(f"named_queries inválido en {pid}.")
    out, seen = [], set()
    for item in raw:
        if not isinstance(item, dict) or set(item) - {"name", "description", "database", "sql", "params"}:
            raise _err(f"{pid}: cada consulta registrada admite name, description, database, sql y params.")
        name = item.get("name")
        if not isinstance(name, str) or not _QNAME_ID_RE.fullmatch(name) or name in seen:
            raise _err(f"{pid}: nombre de consulta registrada inválido o duplicado.")
        seen.add(name)
        desc = item.get("description") or ""
        if not isinstance(desc, str) or len(desc) > 300:
            raise _err(f"{pid}/{name}: description inválida (máx. 300).")
        db = item.get("database") or databases[0]
        match = next((d for d in databases if isinstance(db, str) and d.casefold() == db.casefold()), None)
        if match is None:
            raise _err(f"{pid}/{name}: la base no está autorizada en el perfil.")
        params = item.get("params") or []
        if not isinstance(params, list) or len(params) > 20:
            raise _err(f"{pid}/{name}: params inválido.")
        norm_params = []
        for p in params:
            if (not isinstance(p, dict) or set(p) - {"name", "type", "max_length"}
                    or not isinstance(p.get("name"), str) or not _QNAME_ID_RE.fullmatch(p["name"])
                    or p.get("type") not in PARAM_TYPES):
                raise _err(f"{pid}/{name}: cada parámetro requiere name y type ({', '.join(PARAM_TYPES)}).")
            ml = p.get("max_length", 200)
            if isinstance(ml, bool) or not isinstance(ml, int) or not 1 <= ml <= 400:
                raise _err(f"{pid}/{name}: max_length entre 1 y 400.")
            norm_params.append({"name": p["name"], "type": p["type"], "max_length": ml})
        if len({p["name"] for p in norm_params}) != len(norm_params):
            raise _err(f"{pid}/{name}: parámetros duplicados.")
        sql = item.get("sql")
        try:
            dbq.validate_named_sql(sql, len(norm_params))
        except InvalidParameterError as err:
            raise _err(f"{pid}/{name}: {err}") from None
        out.append({"name": name, "description": desc, "database": match, "sql": sql.strip(),
                    "params": norm_params})
    return tuple(out)


def validate_profile(raw: Any) -> dict:
    if not isinstance(raw, dict):
        raise _err("cada perfil debe ser un objeto.")
    pid = raw.get("id")
    if not isinstance(pid, str) or not _ID_RE.fullmatch(pid):
        raise _err("id inválido (minúsculas, dígitos y guiones; máx. 41).")
    _forbidden(raw, pid)
    unknown = set(raw) - PROFILE_KEYS
    if unknown:
        raise _err(f"{pid}: claves no reconocidas: {', '.join(sorted(unknown))}.")
    name = raw.get("name") or pid
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80:
        raise _err(f"{pid}: name inválido (1 a 80 caracteres).")
    desc = raw.get("description") or ""
    if not isinstance(desc, str) or len(desc) > 300:
        raise _err(f"{pid}: description inválida (máx. 300).")
    engine = raw.get("engine", "sqlserver")
    if engine not in ENGINES:
        raise _err(f"{pid}: motor no soportado (solo sqlserver).")
    env = raw.get("environment")
    if env not in ENVIRONMENTS:
        raise _err(f"{pid}: environment debe ser DEV, CERT o PROD.")
    host = raw.get("host")
    if not isinstance(host, str) or not _HOST_RE.fullmatch(host):
        raise _err(f"{pid}: host inválido (nombre DNS o IP, sin puerto).")
    port = raw.get("port")
    if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
        raise _err(f"{pid}: port debe estar entre 1 y 65535.")
    instance = raw.get("instance") or None
    if instance is not None and (not isinstance(instance, str) or not _INSTANCE_RE.fullmatch(instance)):
        raise _err(f"{pid}: instance inválida.")
    databases = _idents(raw.get("databases"), "databases", pid)
    schemas = _idents(raw.get("schemas", ["dbo"]), "schemas", pid)
    auth = raw.get("authentication", "sql_login")
    if auth not in AUTH_MODES:
        raise _err(f"{pid}: authentication debe ser windows_integrated o sql_login.")
    user = raw.get("user") or None
    if auth == "sql_login" and (not isinstance(user, str) or not _USER_RE.fullmatch(user)):
        raise _err(f"{pid}: sql_login requiere user válido.")
    if auth == "windows_integrated":
        user = None
    tls = raw.get("tls") or {}
    if not isinstance(tls, dict) or set(tls) - {"host_name_in_certificate", "exception"}:
        raise _err(f"{pid}: tls solo admite host_name_in_certificate y exception.")
    exception = validate_tls_exception(tls.get("exception"), pid, env)
    hnic = tls.get("host_name_in_certificate") or None
    if hnic is not None and (not isinstance(hnic, str) or not _HOST_RE.fullmatch(hnic)):
        raise _err(f"{pid}: host_name_in_certificate inválido.")
    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise _err(f"{pid}: enabled debe ser true o false.")
    tiers_raw = raw.get("tiers", ["metadata"])
    if not isinstance(tiers_raw, list) or not tiers_raw or any(t not in TIERS for t in tiers_raw):
        raise _err(f"{pid}: tiers debe ser una lista de {', '.join(TIERS)}.")
    tiers = tuple(t for t in TIERS if t in tiers_raw)
    if "metadata" not in tiers:
        raise _err(f"{pid}: el nivel metadata es obligatorio.")
    not_allowed = [t for t in tiers if t not in TIERS_BY_ENV[env]]
    if not_allowed:
        raise _err(f"{pid}: {env} solo admite {', '.join(TIERS_BY_ENV[env])}; las consultas de datos en producción "
                   "requieren aprobación de Seguridad de la Información y no están disponibles en esta versión.")
    objects_raw = raw.get("objects") or []
    if not isinstance(objects_raw, list) or len(objects_raw) > MAX_OBJECTS:
        raise _err(f"{pid}: objects inválido.")
    objects = []
    for o in objects_raw:
        parts = o.split(".") if isinstance(o, str) else []
        if len(parts) != 2 or not all(_IDENT_RE.fullmatch(p.strip()) for p in parts) or "*" in o:
            raise _err(f"{pid}: objects usa esquema.nombre explícito, sin comodines.")
        if parts[0].strip().casefold() not in {s.casefold() for s in schemas}:
            raise _err(f"{pid}: el objeto {o} no está en un esquema autorizado.")
        objects.append(f"{parts[0].strip()}.{parts[1].strip()}")
    if "structured_query" in tiers and not objects:
        raise _err(f"{pid}: structured_query requiere la lista explícita objects.")
    blocked = _idents(raw.get("blocked_columns"), "blocked_columns", pid, required=False)
    named = _named_queries(raw.get("named_queries"), pid, databases)
    if "named_queries" in tiers and not named:
        raise _err(f"{pid}: el nivel named_queries requiere al menos una consulta registrada.")
    profile = {"id": pid, "name": name.strip(), "description": desc, "engine": engine, "environment": env,
               "host": host, "port": port, "instance": instance, "databases": list(databases),
               "schemas": list(schemas), "authentication": auth, "user": user,
               "tls": {"host_name_in_certificate": hnic, "exception": exception}, "enabled": enabled,
               "tiers": list(tiers),
               "objects": objects, "blocked_columns": list(blocked), "named_queries": [dict(q) for q in named],
               "limits": _limits(raw.get("limits"), pid)}
    if not sqlmeta._SERVER_RE.fullmatch(server_string(profile)):
        raise _err(f"{pid}: combinación de host, instancia y puerto inválida.")
    return profile


def _iso_date(value: Any, label: str, pid: str) -> date:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise _err(f"{pid}: tls.exception.{label} debe ser una fecha AAAA-MM-DD.")
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise _err(f"{pid}: tls.exception.{label} no es una fecha válida.") from None


def validate_tls_exception(raw: Any, pid: str, env: str) -> dict | None:
    """None = modo estricto. Una excepción vencida sigue siendo válida en el archivo, pero no se aplica."""
    if raw in (None, {}):
        return None
    if not isinstance(raw, dict) or set(raw) - TLS_EXCEPTION_KEYS:
        raise _err(f"{pid}: tls.exception admite {', '.join(sorted(TLS_EXCEPTION_KEYS))}.")
    mode = raw.get("mode")
    if mode not in TLS_EXCEPTION_RULES:
        raise _err(f"{pid}: tls.exception.mode debe ser {' o '.join(TLS_EXCEPTION_RULES)}.")
    rule = TLS_EXCEPTION_RULES[mode]
    if env not in rule["envs"]:
        raise _err(f"{pid}: la excepción {mode} solo se admite en {', '.join(rule['envs'])}.")
    reason = raw.get("reason")
    if not isinstance(reason, str) or not 20 <= len(reason.strip()) <= 500:
        raise _err(f"{pid}: tls.exception.reason obligatorio (20 a 500 caracteres).")
    for key in ("approval_reference", "approved_by_role"):
        if not isinstance(raw.get(key), str) or not _REF_RE.fullmatch(raw[key].strip()):
            raise _err(f"{pid}: tls.exception.{key} obligatorio (3 a 80 caracteres).")
    approved, expires = (_iso_date(raw.get(k), k, pid) for k in ("approved_at", "expires_at"))
    if not approved <= expires <= approved + timedelta(days=rule["max_days"]):
        raise _err(f"{pid}: la excepción {mode} vence como máximo {rule['max_days']} días después de approved_at.")
    pin = raw.get("pinned_sha256") or None
    if mode == "pinned":
        if not isinstance(pin, str) or not _SHA256_RE.fullmatch(pin.lower()):
            raise _err(f"{pid}: el modo pinned requiere pinned_sha256 (64 hexadecimales).")
        pin = pin.lower()
    elif pin is not None:
        raise _err(f"{pid}: pinned_sha256 solo aplica al modo pinned.")
    return {"mode": mode, "pinned_sha256": pin, "reason": reason.strip(),
            "approval_reference": raw["approval_reference"].strip(), "approved_by_role": raw["approved_by_role"].strip(),
            "approved_at": approved.isoformat(), "expires_at": expires.isoformat()}


def active_tls_exception(profile: dict, today: date | None = None) -> dict | None:
    """Excepción vigente o None (sin excepción o vencida: modo estricto, reversión automática)."""
    exc = (profile.get("tls") or {}).get("exception")
    if not exc:
        return None
    return exc if (today or date.today()) <= date.fromisoformat(exc["expires_at"]) else None


def pin_path(profile_id: str) -> Path:
    return state_dir() / "certs" / f"{profile_id}.cer"


def server_string(profile: dict) -> str:
    value = profile["host"]
    if profile.get("instance"):
        value += "\\" + profile["instance"]
    if profile.get("port"):
        value += f",{profile['port']}"
    return value


def validate_document(data: Any) -> dict:
    if not isinstance(data, dict) or set(data) - {"version", "default_profile", "profiles"}:
        raise _err("documento inválido (version, default_profile, profiles).")
    if data.get("version", 1) != 1:
        raise _err("versión de documento no soportada.")
    raw = data.get("profiles") or []
    if not isinstance(raw, list) or len(raw) > MAX_PROFILES:
        raise _err("profiles debe ser una lista.")
    profiles: dict[str, dict] = {}
    for item in raw:
        p = validate_profile(item)
        if p["id"] in profiles:
            raise _err(f"id duplicado {p['id']}.")
        profiles[p["id"]] = p
    default = data.get("default_profile") or None
    if default is not None and default not in profiles:
        raise _err("default_profile no corresponde a ningún perfil.")
    return {"version": 1, "default_profile": default, "profiles": profiles}


def to_json(doc: dict) -> dict:
    return {"version": 1, "default_profile": doc.get("default_profile"),
            "profiles": list(doc.get("profiles", {}).values())}


def load_document(path: Path | str | None = None) -> dict:
    """Sin archivo = sin perfiles (no es error). Archivo ilegible o inválido = ConfigurationError (fail-closed)."""
    target = Path(path) if path else profiles_path()
    if not target.exists():
        return {"version": 1, "default_profile": None, "profiles": {}}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise _err("archivo ilegible o JSON inválido.") from None
    return validate_document(data)


def resolve(doc: dict, profile: Any, database: Any, allow_disabled: bool = False) -> tuple[dict, str]:
    profiles = doc["profiles"]
    if profile in (None, ""):
        pid = doc.get("default_profile")
        if pid is None:
            enabled = [p for p in profiles.values() if p["enabled"]]
            if len(enabled) != 1:
                raise InvalidParameterError("Indique profile (id de db_list_profiles).")
            pid = enabled[0]["id"]
    else:
        pid = str(profile).strip().casefold()
    entry = profiles.get(pid)
    if entry is None or not (entry["enabled"] or allow_disabled):
        raise NotFoundError("Perfil no encontrado o deshabilitado (use db_list_profiles).")
    if database in (None, ""):
        if len(entry["databases"]) != 1:
            raise InvalidParameterError("Indique database (una de las bases del perfil).")
        return entry, entry["databases"][0]
    for db in entry["databases"]:
        if isinstance(database, str) and database.strip().casefold() == db.casefold():
            return entry, db
    raise NotFoundError("Base de datos no autorizada en el perfil.")


def _public_exception(p: dict) -> dict | None:
    exc = p["tls"].get("exception")
    if not exc:
        return None
    active = active_tls_exception(p) is not None
    return {"mode": exc["mode"], "expires_at": exc["expires_at"], "active": active,
            "warning": ("Excepción TLS vigente: " + ("el certificado es el fijado por el administrador."
                        if exc["mode"] == "pinned" else "NO se verifica la identidad del servidor (solo cifrado)."))
            if active else "Excepción TLS vencida: el perfil usa validación estricta."}


def public_profile(p: dict) -> dict:
    """Vista para el modelo: sin host, puerto, usuario ni SQL de las consultas registradas."""
    return {"profile": p["id"], "name": p["name"], "description": p["description"], "engine": p["engine"],
            "environment": p["environment"], "databases": p["databases"], "schemas": p["schemas"],
            "tiers": p["tiers"],
            "tls_exception": _public_exception(p),
            "objects": p["objects"] if "structured_query" in p["tiers"] else [],
            "named_queries": ([{"name": q["name"], "description": q["description"], "database": q["database"],
                                "params": [{"name": x["name"], "type": x["type"]} for x in q["params"]]}
                               for q in p["named_queries"]] if "named_queries" in p["tiers"] else [])}
