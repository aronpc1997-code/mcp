"""Reglas de uso de perfiles para las herramientas db_*: perfil habilitado, nivel autorizado, límites y auditoría.

Cada llamada relee profiles.json (sin reinicio para cambios del panel) y la contraseña del Administrador de
credenciales. La auditoría registra herramienta, perfil, ambiente, base, objeto o consulta, columnas y operadores;
nunca valores de filtros, parámetros ni filas.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import sql_metadata as sqlmeta
from azure_devops import AzureDevOpsError, InvalidParameterError, NotFoundError, RateLimitError

from . import adapters, profiles as prof, query as dbq, secrets as sec

AUDIT_MAX_BYTES = 5 * 1024 * 1024
KINDS = {"table": ("sql_list_views", ("U",)), "view": ("sql_list_views", ("V",)),
         "procedure": ("sql_list_stored_procedures", ("P", "PC")),
         "function": ("sql_list_views", sqlmeta.FUNCTION_TYPES)}


class DatabaseService:
    def __init__(self, path: Path | str | None = None, secret_store=None,
                 adapter_factory: Callable[..., Any] | None = None, audit_dir: Path | str | None = None,
                 clock: Callable[[], float] = time.time):
        self._path = Path(path) if path else None
        self._store = secret_store
        self._factory = adapter_factory or adapters.create
        self._audit_dir = Path(audit_dir) if audit_dir else None
        self._clock = clock
        self._calls: dict[str, deque] = {}
        self._expired_seen: set = set()
        self._lock = threading.Lock()

    @classmethod
    def from_environment(cls) -> "DatabaseService":
        return cls()

    def __repr__(self) -> str:
        return "DatabaseService(<credenciales ocultas>)"

    # -- infraestructura
    def _doc(self) -> dict:
        return prof.load_document(self._path)

    def _secret_store(self):
        if self._store is None:
            self._store = sec.WindowsSecretStore()
        return self._store

    def _audit_file(self) -> Path:
        return (self._audit_dir or (self._path.parent if self._path else prof.state_dir())) / "audit.jsonl"

    def _audit(self, tool: str, p: dict | None, database: str | None, outcome: str, **data: Any) -> None:
        record = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "tool": tool,
                  "profile": p["id"] if p else None, "environment": p["environment"] if p else None,
                  "database": database, "outcome": outcome, **data}
        path = self._audit_file()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists() and path.stat().st_size > AUDIT_MAX_BYTES:
                os.replace(path, path.with_suffix(".jsonl.1"))
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _rate(self, p: dict) -> None:
        now = self._clock()
        with self._lock:
            calls = self._calls.setdefault(p["id"], deque())
            while calls and now - calls[0] > 60:
                calls.popleft()
            if len(calls) >= p["limits"]["queries_per_minute"]:
                raise RateLimitError("Límite de consultas por minuto del perfil alcanzado.", retry_after=60)
            calls.append(now)

    def _target(self, profile: Any, database: Any, tier: str, allow_disabled: bool = False) -> tuple[dict, str]:
        p, db = prof.resolve(self._doc(), profile, database, allow_disabled=allow_disabled)
        if tier not in p["tiers"]:
            raise InvalidParameterError(f"El perfil {p['id']} no tiene habilitado el nivel {tier}.")
        return p, db

    def _pin_dir(self) -> Path:
        return (self._path.parent if self._path else prof.state_dir()) / "certs"

    def _adapter(self, p: dict):
        password = sec.password_for(self._secret_store(), p)
        if self._factory is adapters.create:
            return self._factory(p, password, pin_dir=self._pin_dir())
        return self._factory(p, password)

    def _tls_event(self, event: str, p: dict, **data: Any) -> None:
        """Bitácora de excepciones TLS (alta, baja, vencimiento). El panel escribe en el mismo archivo."""
        record = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event,
                  "profile": p["id"], "environment": p["environment"], **data}
        path = self._audit_file().with_name("tls_exceptions.jsonl")
        try:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _note_expired(self, adapter, p: dict) -> None:
        if getattr(adapter, "tls_exception_expired", False):
            exc = p["tls"]["exception"]
            key = (p["id"], exc["expires_at"])
            if key not in self._expired_seen:
                self._expired_seen.add(key)
                self._tls_event("tls_exception_expired", p, mode=exc["mode"], expires_at=exc["expires_at"],
                                approval_reference=exc["approval_reference"])

    def _call(self, tool: str, profile: Any, database: Any, tier: str, fn: Callable[[Any, dict, str], Any],
              allow_disabled: bool = False, **audit: Any) -> Any:
        p = db = adapter = None
        started = self._clock()
        try:
            p, db = self._target(profile, database, tier, allow_disabled)
            adapter = self._adapter(p)
            self._note_expired(adapter, p)
            self._rate(p)  # solo cuenta las llamadas que llegan a conectarse
            result = fn(adapter, p, db)
        except AzureDevOpsError as err:
            self._audit(tool, p, db, "error", error_kind=err.kind, tls_mode=getattr(adapter, "tls_mode", None),
                        **audit)
            raise
        rows = result.get("row_count") if isinstance(result, dict) else None
        self._audit(tool, p, db, "ok", ms=int((self._clock() - started) * 1000), tls_mode=adapter.tls_mode,
                    **({"rows": rows} if rows is not None else {}), **audit)
        if isinstance(result, dict) and adapter.tls_mode != "strict":
            result["tls_exception"] = prof._public_exception(p)
        return result

    # -- herramientas
    def list_profiles(self) -> dict:
        doc = self._doc()
        items = [prof.public_profile(p) for p in doc["profiles"].values() if p["enabled"]]
        return {"profiles": items, "default_profile": doc["default_profile"] if any(
            i["profile"] == doc["default_profile"] for i in items) else None,
                "note": "Solo perfiles habilitados en el panel Blue Demon. PROD admite solo metadatos."}

    def health_check(self, profile: Any = None, database: Any = None, allow_disabled: bool = False) -> dict:
        def fn(adapter, p, db):
            result = adapter.metadata().health_check(p["id"], db)
            if adapter.tls_mode == "trust_server_certificate":
                result["certificate_validation"] = "EXCEPCIÓN: sin verificación de identidad (TrustServerCertificate=yes)"
            elif adapter.tls_mode == "pinned":
                result["certificate_validation"] = "EXCEPCIÓN: certificado fijado (ServerCertificate)"
            result.update({"profile": p["id"], "environment": p["environment"], "driver": adapter.driver,
                           "tls_mode": adapter.tls_mode,
                           "host_name_in_certificate": p["tls"]["host_name_in_certificate"]})
            result.pop("server", None)
            return result
        return self._call("db_health_check", profile, database, "metadata", fn, allow_disabled=allow_disabled)

    def list_objects(self, kind: Any = "table", profile: Any = None, database: Any = None, schema: Any = None,
                     contains: Any = None, top: Any = None, skip: Any = None) -> dict:
        if kind not in KINDS:
            raise InvalidParameterError(f"kind debe ser {', '.join(KINDS)}.")
        tool, types = KINDS[kind]

        def fn(adapter, p, db):
            result = adapter.metadata()._list(tool, types, p["id"], db, schema, contains, top, skip)
            result.pop("server", None)
            return {"profile": p["id"], "kind": kind, **result}
        return self._call("db_list_objects", profile, database, "metadata", fn, kind=kind)

    def describe_table(self, name: Any, profile: Any = None, database: Any = None, schema: Any = None) -> dict:
        def fn(adapter, p, db):
            result = adapter.metadata().get_table_schema(name, p["id"], db, schema)
            result.pop("server", None)
            catalog = dbq.eligible_columns([{"name": c["name"], "type": c["type"]} for c in result["columns"]],
                                           p["blocked_columns"], ())
            for c in result["columns"]:
                info = catalog[c["name"].casefold()]
                c["queryable"] = info["allowed"]
                if not info["allowed"]:
                    c["not_queryable_reason"] = info["reason"]
            return {"profile": p["id"], **result}
        return self._call("db_describe_table", profile, database, "metadata", fn, object=str(name)[:200])

    def get_definition(self, name: Any, kind: Any = "procedure", profile: Any = None, database: Any = None,
                       schema: Any = None) -> dict:
        methods = {"procedure": "get_stored_procedure", "view": "get_view_definition",
                   "function": "get_function_definition"}
        if kind not in methods:
            raise InvalidParameterError("kind debe ser procedure, view o function.")

        def fn(adapter, p, db):
            result = getattr(adapter.metadata(), methods[kind])(name, p["id"], db, schema)
            result.pop("server", None)
            return {"profile": p["id"], **result}
        return self._call("db_get_definition", profile, database, "metadata", fn, object=str(name)[:200], kind=kind)

    def named_query(self, name: Any, params: Any = None, profile: Any = None) -> dict:
        # El perfil se resuelve primero para conocer la base de la consulta registrada.
        entry = self._profile_only(self._doc(), profile)
        q = next((x for x in entry["named_queries"] if isinstance(name, str) and x["name"] == name.strip()), None)
        if q is None:
            raise NotFoundError("Consulta registrada no encontrada en el perfil (ver db_list_profiles).")
        values = dbq.coerce_params(q["params"], params)

        def fn(adapter, p, db):
            raw = adapter.named(db, q["sql"], values, p["limits"]["max_rows"])
            hidden = dbq.sensitive_result_columns(raw["columns"], p["blocked_columns"])
            lim = p["limits"]
            out = dbq.format_rows(raw["columns"], raw["rows"], lim["max_rows"], lim["max_cell_chars"],
                                  lim["max_response_kb"], hidden)
            return {"profile": p["id"], "database": db, "query": q["name"], **out,
                    "hidden_columns": hidden}
        return self._call("db_named_query", entry["id"], q["database"], "named_queries", fn, query=q["name"])

    @staticmethod
    def _profile_only(doc: dict, profile: Any) -> dict:
        if profile in (None, ""):
            pid = doc.get("default_profile")
            if pid is None:
                enabled = [p for p in doc["profiles"].values() if p["enabled"]]
                if len(enabled) != 1:
                    raise InvalidParameterError("Indique profile (id de db_list_profiles).")
                pid = enabled[0]["id"]
        else:
            pid = str(profile).strip().casefold()
        entry = doc["profiles"].get(pid)
        if entry is None or not entry["enabled"]:
            raise NotFoundError("Perfil no encontrado o deshabilitado (use db_list_profiles).")
        return entry

    def query(self, object_name: Any, columns: Any = None, filters: Any = None, order_by: Any = None,
              top: Any = None, profile: Any = None, database: Any = None) -> dict:
        def fn(adapter, p, db):
            lim = p["limits"]
            n = lim["max_rows"] if top is None else top
            if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= lim["max_rows"]:
                raise InvalidParameterError(f"top debe estar entre 1 y {lim['max_rows']}.")
            schema, name = self._allowed_object(p, object_name)
            raw = adapter.structured(db, schema, name, {"columns": columns, "filters": filters,
                                                        "order_by": order_by}, n)
            out = dbq.format_rows(raw["columns"], raw["rows"], n, lim["max_cell_chars"], lim["max_response_kb"])
            out["warnings"] = raw["warnings"] + out["warnings"]
            return {"profile": p["id"], "database": db, "object": raw["object"], **out,
                    "excluded_columns": raw["excluded_columns"]}
        shape = {"object": str(object_name)[:200],
                 "filter_columns": [f.get("column") for f in filters if isinstance(f, dict)][:10]
                 if isinstance(filters, list) else [],
                 "filter_ops": [f.get("op", "eq") for f in filters if isinstance(f, dict)][:10]
                 if isinstance(filters, list) else []}
        return self._call("db_query", profile, database, "structured_query", fn, **shape)

    @staticmethod
    def _allowed_object(p: dict, object_name: Any) -> tuple[str, str]:
        schema, name = sqlmeta._name(object_name, "object")
        matches = [o for o in p["objects"]
                   if o.split(".")[1].casefold() == name.casefold()
                   and (schema is None or o.split(".")[0].casefold() == schema.casefold())]
        if not matches:
            raise NotFoundError("Objeto no autorizado para consultas en el perfil (ver objects en db_list_profiles).")
        if len(matches) > 1:
            raise InvalidParameterError("Nombre ambiguo; indique esquema.nombre.")
        s, n = matches[0].split(".")
        return s, n
