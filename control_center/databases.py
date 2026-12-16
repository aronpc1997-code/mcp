"""Sección «Bases de datos» del panel: administración de perfiles (sin secretos), contraseñas y prueba de conexión.

La validación es la misma que aplica el MCP (db_connector.profiles); el panel no puede escribir un perfil que el MCP
rechazaría. Cada escritura deja copia del archivo anterior. Las contraseñas van al Administrador de credenciales y
nunca vuelven por HTTP. La prueba de conexión corre en un proceso aparte con tiempo límite.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import threading
from datetime import date, datetime, timezone
from pathlib import Path

from azure_devops import ConfigurationError
from db_connector import profiles as prof, secrets as sec

PROD_PHRASE = "HABILITAR-BD-PROD"
TLS_PHRASE_PREFIX = "EXCEPCION-TLS-"
MAX_CERT_BYTES = 16 * 1024
TEST_TIMEOUT = 90
MAX_BACKUPS = 10


class AdminError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class DatabaseAdmin:
    def __init__(self, store=None, path: Path | str | None = None, runner=None):
        self._store = store
        self._path = Path(path) if path else None
        self._runner = runner
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path or prof.profiles_path()

    def store(self):
        if self._store is None:
            self._store = sec.WindowsSecretStore()
        return self._store

    def _load(self) -> dict:
        try:
            return prof.load_document(self.path)
        except ConfigurationError as err:
            raise AdminError(409, f"{err} Corrija o restaure el archivo {self.path.name}.") from None

    def _save(self, doc: dict) -> None:
        data = prof.to_json(doc)
        prof.validate_document(data)  # nunca se escribe algo que el MCP rechazaría
        target = self.path
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
            backup = target.with_name(f"{target.name}.{stamp}.bak")
            backup.write_bytes(target.read_bytes())
            olds = sorted(target.parent.glob(f"{target.name}.*.bak"))
            for old in olds[:-MAX_BACKUPS]:
                old.unlink(missing_ok=True)
        tmp = target.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, target)

    def _password_info(self, p: dict) -> dict:
        if p["authentication"] != "sql_login":
            return {"required": False, "present": None, "updated": None}
        try:
            info = self.store().info(p["id"])
        except sec.SecretError:
            info = {"present": None, "updated": None}
        return {"required": True, **info}

    # -- vistas
    def view(self) -> dict:
        try:
            doc = prof.load_document(self.path)
            error = None
        except ConfigurationError as err:
            doc, error = {"default_profile": None, "profiles": {}}, str(err)
        try:
            import sql_metadata
            driver = sql_metadata.available_driver()
        except Exception:  # noqa: BLE001
            driver = None
        return {"path": str(self.path), "error": error, "driver": driver,
                "default_profile": doc["default_profile"],
                "profiles": [{**p, "password": self._password_info(p),
                              "tls_exception_state": ("none" if not p["tls"].get("exception") else
                                                      "active" if prof.active_tls_exception(p) else "expired")}
                             for p in doc["profiles"].values()],
                "options": {"environments": list(prof.ENVIRONMENTS), "tiers": list(prof.TIERS),
                            "tiers_by_environment": {k: list(v) for k, v in prof.TIERS_BY_ENV.items()},
                            "authentication": list(prof.AUTH_MODES), "param_types": list(prof.PARAM_TYPES),
                            "limits": {k: {"default": d, "min": lo, "max": hi} for k, (d, lo, hi) in prof.LIMITS.items()},
                            "prod_phrase": PROD_PHRASE, "tls_phrase_prefix": TLS_PHRASE_PREFIX,
                            "tls_exception_rules": {k: {"environments": list(v["envs"]), "max_days": v["max_days"]}
                                                    for k, v in prof.TLS_EXCEPTION_RULES.items()}}}

    # -- cambios
    def save_profile(self, raw: dict, confirm: str | None = None, original_id: str | None = None) -> dict:
        if not isinstance(raw, dict):
            raise AdminError(400, "Perfil inválido.")
        raw = dict(raw)
        tls = raw.get("tls") if raw.get("tls") is not None else {}
        tls = dict(tls) if isinstance(tls, dict) else tls  # no dict: lo rechaza validate_profile
        with self._lock:
            doc = self._load()
            previous = doc["profiles"].get(original_id or raw.get("id"))
            previous_exc = previous["tls"].get("exception") if previous else None
            if isinstance(tls, dict):
                # La excepción TLS solo se crea, cambia o retira desde su propio formulario (set_tls_exception).
                if tls.get("exception") not in (None, {}, previous_exc):
                    raise AdminError(400, "La excepción TLS se gestiona solo desde su formulario.")
                tls["exception"] = previous_exc
                raw["tls"] = tls
            if previous_exc and original_id and raw.get("id") != original_id:
                raise AdminError(409, "Retire la excepción TLS antes de cambiar el id del perfil.")
            try:
                profile = prof.validate_profile(raw)
            except ConfigurationError as err:
                raise AdminError(400, str(err) + (" Retire o ajuste primero la excepción TLS." if previous_exc
                                                  else "")) from None
            if profile["environment"] == "PROD" and profile["enabled"] and not (
                    previous and previous["enabled"] and previous["environment"] == "PROD"):
                if confirm != PROD_PHRASE:
                    raise AdminError(409, f"Habilitar un perfil PROD requiere escribir {PROD_PHRASE}.")
            if original_id and original_id != profile["id"]:
                if profile["id"] in doc["profiles"]:
                    raise AdminError(409, "Ya existe un perfil con ese id.")
                doc["profiles"].pop(original_id, None)
                if doc["default_profile"] == original_id:
                    doc["default_profile"] = profile["id"]
                try:
                    self.store().delete(original_id)
                except sec.SecretError:
                    pass
            elif not original_id and profile["id"] in doc["profiles"]:
                raise AdminError(409, "Ya existe un perfil con ese id.")
            doc["profiles"][profile["id"]] = profile
            self._save(doc)
        return self.view()

    # -- excepción TLS por perfil
    def _tls_log(self, event: str, p: dict, **data) -> None:
        record = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event, "profile": p["id"],
                  "environment": p["environment"], "windows_user": os.environ.get("USERNAME") or None, **data}
        path = self.path.parent / "tls_exceptions.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def set_tls_exception(self, pid: str, raw: dict, confirm: str | None, certificate_b64: str | None = None,
                          today: date | None = None) -> dict:
        today = today or date.today()
        with self._lock:
            doc = self._load()
            p = doc["profiles"].get(pid)
            if p is None:
                raise AdminError(404, "Perfil no encontrado.")
            if confirm != f"{TLS_PHRASE_PREFIX}{pid}":
                raise AdminError(409, f"Activar la excepción requiere escribir {TLS_PHRASE_PREFIX}{pid}.")
            try:
                exc = prof.validate_tls_exception(raw, pid, p["environment"])
            except ConfigurationError as err:
                raise AdminError(400, str(err)) from None
            if exc is None:
                raise AdminError(400, "Excepción vacía.")
            if not date.fromisoformat(exc["approved_at"]) <= today <= date.fromisoformat(exc["expires_at"]):
                raise AdminError(400, "La autorización debe estar vigente hoy (approved_at ≤ hoy ≤ expires_at).")
            pin_file = self.path.parent / "certs" / f"{pid}.cer"
            if exc["mode"] == "pinned":
                der = _decode_certificate(certificate_b64)
                if hashlib.sha256(der).hexdigest() != exc["pinned_sha256"]:
                    raise AdminError(400, "El SHA-256 del certificado no coincide con pinned_sha256.")
                pin_file.parent.mkdir(parents=True, exist_ok=True)
                pin_file.write_bytes(der)
            elif pin_file.exists():
                pin_file.unlink()
            updated = {**p, "tls": {**p["tls"], "exception": exc}}
            try:
                doc["profiles"][pid] = prof.validate_profile(updated)
            except ConfigurationError as err:
                raise AdminError(400, str(err)) from None
            self._save(doc)
            self._tls_log("tls_exception_enabled", p, mode=exc["mode"], approval_reference=exc["approval_reference"],
                          approved_by_role=exc["approved_by_role"], approved_at=exc["approved_at"],
                          expires_at=exc["expires_at"], reason=exc["reason"], pinned_sha256=exc["pinned_sha256"])
        return self.view()

    def delete_tls_exception(self, pid: str) -> dict:
        with self._lock:
            doc = self._load()
            p = doc["profiles"].get(pid)
            if p is None:
                raise AdminError(404, "Perfil no encontrado.")
            exc = p["tls"].get("exception")
            if not exc:
                raise AdminError(404, "El perfil no tiene excepción TLS.")
            doc["profiles"][pid] = {**p, "tls": {**p["tls"], "exception": None}}
            self._save(doc)
            (self.path.parent / "certs" / f"{pid}.cer").unlink(missing_ok=True)
            self._tls_log("tls_exception_removed", p, mode=exc["mode"], approval_reference=exc["approval_reference"])
        return self.view()

    def delete_profile(self, pid: str) -> dict:
        with self._lock:
            doc = self._load()
            if pid not in doc["profiles"]:
                raise AdminError(404, "Perfil no encontrado.")
            doc["profiles"].pop(pid)
            if doc["default_profile"] == pid:
                doc["default_profile"] = None
            self._save(doc)
        try:
            self.store().delete(pid)
        except sec.SecretError:
            pass
        return self.view()

    def set_default(self, pid: str | None) -> dict:
        with self._lock:
            doc = self._load()
            if pid not in (None, "") and pid not in doc["profiles"]:
                raise AdminError(404, "Perfil no encontrado.")
            doc["default_profile"] = pid or None
            self._save(doc)
        return self.view()

    def set_password(self, pid: str, value) -> dict:
        doc = self._load()
        p = doc["profiles"].get(pid)
        if p is None:
            raise AdminError(404, "Perfil no encontrado.")
        if p["authentication"] != "sql_login":
            raise AdminError(400, "El perfil usa autenticación integrada de Windows; no requiere contraseña.")
        try:
            self.store().set(pid, value)
        except sec.SecretError as err:
            raise AdminError(400, str(err)) from None
        return self.view()

    def delete_password(self, pid: str) -> dict:
        try:
            self.store().delete(pid)
        except sec.SecretError as err:
            raise AdminError(400, str(err)) from None
        return self.view()

    def test(self, pid: str, python_exe: str, project_root: str, env: dict) -> dict:
        doc = self._load()
        p = doc["profiles"].get(pid)
        if p is None:
            raise AdminError(404, "Perfil no encontrado.")
        if p["authentication"] == "sql_login" and not self._password_info(p).get("present"):
            raise AdminError(409, "Guarde primero la contraseña del perfil.")
        runner = self._runner or _run
        try:
            out = runner([python_exe, "-m", "db_connector", "--test", pid], project_root, env, TEST_TIMEOUT)
        except subprocess.TimeoutExpired:
            return {"ok": False, "error_kind": "timeout", "error": f"Sin respuesta en {TEST_TIMEOUT} s."}
        line = next((ln for ln in reversed((out or "").splitlines()) if ln.startswith("{")), None)
        try:
            return json.loads(line) if line else {"ok": False, "error_kind": "internal", "error": "Sin resultado."}
        except ValueError:
            return {"ok": False, "error_kind": "internal", "error": "Resultado ilegible."}


def _decode_certificate(value) -> bytes:
    """Certificado X.509 en DER (base64). Se comprueba que sea un certificado; el SHA-256 lo decide el llamador."""
    if not isinstance(value, str) or not value or len(value) > MAX_CERT_BYTES * 2:
        raise AdminError(400, "El modo pinned requiere el certificado (.cer DER).")
    try:
        der = base64.b64decode(value, validate=True)
        from cryptography import x509
        x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001
        raise AdminError(400, "Certificado inválido: se espera un archivo .cer en formato DER.") from None
    if len(der) > MAX_CERT_BYTES:
        raise AdminError(400, "Certificado demasiado grande.")
    return der


def _run(args: list[str], cwd: str, env: dict, timeout: int) -> str:
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return result.stdout
