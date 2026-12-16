"""Adaptador SQL Server. Reutiliza sql_metadata.py (sin modificarlo): cadena de conexión con Encrypt=yes y
TrustServerCertificate=no fijos, revisión de privilegios, consultas de catálogo, redacción y mapeo de errores.

Agrega solo lo que el perfil necesita: nombre de aplicación propio, HostNameInCertificate (ODBC Driver 18, sigue
validando la cadena de confianza) y sesiones de datos con identidad verificada, LOCK_TIMEOUT y reversión al cerrar.
"""
from __future__ import annotations

import hashlib
import re
from datetime import date
from pathlib import Path
from typing import Any, Callable

import sql_metadata as sqlmeta
from azure_devops import AuthorizationError, AzureDevOpsError, ConfigurationError, NotFoundError, UpstreamError

from .. import profiles, query as dbq
from ..profiles import server_string

APP_NAME = "APP=BlueDemon-DB"
_LEGACY_APP = "APP=MCP-LOCAL-AZUREBG-sql-metadata"
_STRICT_TRUST = "TrustServerCertificate=no"


def _verified_pin(profile: dict, pin_dir: Path) -> Path:
    """Archivo del certificado fijado, solo si su SHA-256 coincide con el aprobado en el perfil."""
    path = pin_dir / f"{profile['id']}.cer"
    try:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        raise ConfigurationError("Falta el certificado fijado del perfil; regístrelo desde el panel.") from None
    if digest != profile["tls"]["exception"]["pinned_sha256"]:
        raise ConfigurationError("El certificado fijado no coincide con el SHA-256 aprobado; conexión rechazada.")
    return path
PRIVILEGE_NAMES = ("sysadmin", "db_owner", "db_datawriter", "db_ddladmin", "insert", "update", "delete", "alter",
                   "execute", "view_definition")
Q_HAS_CLASSIFICATION = "/* bd:classification_check */ SELECT CASE WHEN OBJECT_ID('sys.sensitivity_classifications') IS NULL THEN 0 ELSE 1 END"
Q_CLASSIFIED = ("/* bd:classified */ SELECT c.name FROM sys.sensitivity_classifications sc JOIN sys.columns c"
                " ON c.object_id = sc.major_id AND c.column_id = sc.minor_id WHERE sc.major_id = ?")
CATALOG_LIMIT = 2000

# Códigos SSPI/CryptoAPI (HRESULT con signo) que el driver ODBC incluye entre paréntesis al fallar el TLS.
# Permiten distinguir la causa sin devolver el texto del driver.
TLS_CODES = {
    -2146893019: "untrusted",   # SEC_E_UNTRUSTED_ROOT 0x80090325
    -2146762487: "untrusted",   # CERT_E_UNTRUSTEDROOT 0x800B0109
    -2146893022: "name",        # SEC_E_WRONG_PRINCIPAL 0x80090322
    -2146762481: "name",        # CERT_E_CN_NO_MATCH 0x800B010F
    -2146893016: "expired",     # SEC_E_CERT_EXPIRED 0x80090328
    -2146762495: "expired",     # CERT_E_EXPIRED 0x800B0101
}
TLS_TEXT = (
    ("untrusted", ("not trusted", "no es de confianza", "untrusted", "no confiable")),
    ("name", ("principal name", "nombre de entidad", "name in the certificate", "does not match")),
    ("expired", ("expired", "expirado", "caducado")),
)
TLS_MESSAGES = {
    "untrusted": ("el certificado del servidor no es de confianza para este equipo (autofirmado o emitido por una CA "
                  "no instalada). Corrección: certificado emitido por una CA de confianza (DBA/Seguridad)."),
    "name": ("el nombre del certificado no coincide con el destino configurado. Corrección: conectar con el nombre "
             "que figura en el certificado o usar host_name_in_certificate con ODBC Driver 18."),
    "expired": "el certificado del servidor está vencido. Corrección: renovarlo (DBA).",
}


def classify_tls(err: Exception) -> UpstreamError | None:
    """Error TLS con su causa (confianza, nombre o vigencia) y el código numérico; nunca el texto del driver."""
    text = " ".join(str(a) for a in getattr(err, "args", ())).lower()
    if not any(k in text for k in ("ssl", "tls", "certificate", "certificado")):
        return None
    codes = [int(c) for c in re.findall(r"\((-21\d{8})\)", text)]
    cause = next((TLS_CODES[c] for c in codes if c in TLS_CODES), None)
    if cause is None:
        cause = next((name for name, words in TLS_TEXT if any(w in text for w in words)), None)
    state = getattr(err, "args", (None,))[0]
    ref = f"SQLSTATE {state if isinstance(state, str) and re.fullmatch(r'[0-9A-Z]{5}', state) else 'desconocido'}"
    if codes:
        ref += f", código {codes[0]}"
    detail = TLS_MESSAGES.get(cause, "causa no identificada; revise el certificado con el DBA.")
    return TlsError(f"Falló la validación TLS del servidor SQL ({ref}): {detail} La validación no se desactiva.",
                    cause or "unknown")


class TlsError(UpstreamError):
    def __init__(self, message: str, cause: str):
        super().__init__(message)
        self.tls_cause = cause


class SqlServerAdapter:
    engine = "sqlserver"

    def __init__(self, profile: dict, password: str | None, driver: str | None = None,
                 connect: Callable[[str, int], Any] | None = None, pin_dir: Path | str | None = None,
                 today: date | None = None):
        self.profile = profile
        self._password = password
        self.driver = driver or sqlmeta.available_driver()
        if not self.driver:
            raise ConfigurationError("No hay pyodbc ni ODBC Driver 17/18 for SQL Server disponibles.")
        self.host_name_in_certificate = profile["tls"]["host_name_in_certificate"]
        if self.host_name_in_certificate and "18" not in self.driver:
            raise ConfigurationError("host_name_in_certificate requiere ODBC Driver 18 for SQL Server, que no está "
                                     "instalado; la validación del certificado no se desactiva.")
        # Excepción TLS por perfil: solo la de ESTE perfil, solo si está vigente. Vencida = modo estricto.
        self.tls_exception = profiles.active_tls_exception(profile, today)
        self.tls_exception_expired = bool(profile["tls"].get("exception")) and self.tls_exception is None
        self.tls_mode = self.tls_exception["mode"] if self.tls_exception else "strict"
        self._pin_file = None
        if self.tls_mode == "pinned":
            if "18" not in self.driver:
                raise ConfigurationError("La excepción 'pinned' requiere ODBC Driver 18.1 o superior (no instalado); "
                                         "no se usa otro modo en su lugar.")
            self._pin_file = _verified_pin(profile, Path(pin_dir) if pin_dir else profiles.pin_path(profile["id"]).parent)
        self._connect_raw = connect or sqlmeta.default_connect

    def __repr__(self) -> str:
        return f"SqlServerAdapter({self.profile['id']}, <credencial oculta>)"

    # -- conexión
    def _augment(self, conn_str: str) -> str:
        conn_str = conn_str.replace(_LEGACY_APP, APP_NAME)
        if self.host_name_in_certificate:
            conn_str += f"HostNameInCertificate={sqlmeta._braced(self.host_name_in_certificate)};"
        if self.tls_mode == "trust_server_certificate":
            conn_str = conn_str.replace(_STRICT_TRUST, "TrustServerCertificate=yes", 1)
        elif self.tls_mode == "pinned":
            conn_str += f"ServerCertificate={sqlmeta._braced(str(self._pin_file))};"
        if "Encrypt=yes" not in conn_str:  # nunca se quita el cifrado, en ningún modo
            raise ConfigurationError("Cadena de conexión sin Encrypt=yes; conexión rechazada.")
        return conn_str

    def _connect(self, conn_str: str, timeout: int):
        return self._open(self._augment(conn_str), timeout)

    def _open(self, conn_str: str, timeout: int):
        try:
            return self._connect_raw(conn_str, timeout)
        except AzureDevOpsError:
            raise
        except Exception as err:
            tls = classify_tls(err)
            if tls is not None:
                raise tls from None
            raise

    def connection_string(self, database: str) -> str:
        p = self.profile
        return self._augment(sqlmeta.build_connection_string(
            server_string(p), database, self.driver, p["authentication"], p["user"], self._password,
            p["limits"]["login_timeout_seconds"]))

    # -- metadatos (reutiliza SqlMetadataClient con una política construida desde el perfil)
    def metadata(self) -> sqlmeta.SqlMetadataClient:
        p = self.profile
        entry = {"alias": p["id"], "server": server_string(p), "databases": tuple(p["databases"]),
                 "schemas": tuple(p["schemas"]), "environment": p["environment"]}
        policy = sqlmeta.SqlPolicy({p["id"]: entry}, tools=sqlmeta.DEFAULT_TOOLS, authentication=p["authentication"],
                                   login_timeout=p["limits"]["login_timeout_seconds"],
                                   query_timeout=p["limits"]["query_timeout_seconds"], refuse_privileged_identity=True,
                                   jobs_enabled=False)
        return sqlmeta.SqlMetadataClient(policy, connect=self._connect, driver=self.driver,
                                         credentials={"user": p["user"], "password": self._password})

    # -- datos
    def data_session(self, database: str, work: Callable[[Callable[..., tuple]], Any]) -> Any:
        """Conexión de solo lectura: verifica que la identidad no pueda escribir, fija LOCK_TIMEOUT, ejecuta y revierte."""
        limits = self.profile["limits"]
        conn_str = self.connection_string(database)
        conn = None
        try:
            conn = self._open(conn_str, limits["login_timeout_seconds"])
            conn.timeout = limits["query_timeout_seconds"]

            def execute(sql: str, params: list | tuple = (), limit: int = CATALOG_LIMIT) -> tuple[list, list]:
                cursor = conn.cursor()
                try:
                    cursor.execute(sql, *params)
                    if cursor.description is None:
                        return [], []
                    cols = [d[0] for d in cursor.description]
                    rows = cursor.fetchmany(limit)
                finally:
                    cursor.close()
                return cols, [tuple(r) for r in rows]

            _, rows = execute(sqlmeta.Q_PRIVILEGES)
            flags = {n: bool(v) for n, v in zip(PRIVILEGE_NAMES, rows[0])} if rows else {}
            if not rows or any(flags.get(n) for n in PRIVILEGE_NAMES[:8]):
                raise AuthorizationError("La identidad SQL del perfil tiene permisos de escritura o administración; "
                                         "por mínimo privilegio no se usa para consultas. Use un login dedicado.")
            execute(f"SET LOCK_TIMEOUT {int(limits['lock_timeout_ms'])}")
            return work(execute)
        except AzureDevOpsError:
            raise
        except Exception as err:  # errores del driver ODBC: solo SQLSTATE y número
            raise sqlmeta.map_driver_error(err) from None
        finally:
            if conn is not None:
                for action in (conn.rollback, conn.close):
                    try:
                        action()
                    except Exception:
                        pass

    def structured(self, database: str, schema: str, name: str, request: dict, top: int) -> dict:
        blocked = self.profile["blocked_columns"]

        def work(execute):
            _, found = execute(sqlmeta.Q_RESOLVE.format(types="?, ?", schemas="?"), [name, "U", "V", schema])
            if len(found) != 1:
                raise NotFoundError("Objeto no encontrado (o sin permiso para verlo).")
            object_id, real_schema, real_name = found[0][0], found[0][1], found[0][2]
            _, cols = execute(sqlmeta.Q_COLUMNS, [object_id])
            classified, warnings = [], []
            try:
                _, has = execute(Q_HAS_CLASSIFICATION)
                if has and has[0][0]:
                    classified = [r[0] for r in execute(Q_CLASSIFIED, [object_id])[1]]
            except AzureDevOpsError:
                raise
            except Exception:
                warnings.append("No se pudo leer la clasificación de sensibilidad de SQL Server; se aplica la heurística.")
            catalog = dbq.eligible_columns([{"name": c[1], "type": c[2]} for c in cols], blocked, classified)
            sql, params, selected = dbq.build_structured(real_schema, real_name, catalog, request, top)
            names, rows = execute(sql, params, limit=top + 1)
            excluded = [{"column": c["name"], "reason": c["reason"]} for c in catalog.values() if not c["allowed"]]
            return {"object": f"{real_schema}.{real_name}", "columns": names or selected, "rows": rows,
                    "excluded_columns": excluded, "warnings": warnings}
        return self.data_session(database, work)

    def named(self, database: str, sql: str, params: list, max_rows: int) -> dict:
        def work(execute):
            names, rows = execute(sql, params, limit=max_rows + 1)
            return {"columns": names, "rows": rows}
        return self.data_session(database, work)
