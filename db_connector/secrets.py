"""Contraseñas de perfiles en el Administrador de credenciales de Windows (DPAPI, usuario actual).

Espacio de nombres propio (BlueDemon-DB:<perfil>), separado de MCP-LOCAL-AZUREBG. Los valores nunca se devuelven por
HTTP ni se escriben en logs, argumentos o variables de entorno: el MCP los lee aquí en el momento de conectar.
"""
from __future__ import annotations

import re
import sys

from azure_devops import ConfigurationError

SERVICE = "BlueDemon-DB"
MAX_LEN = 256
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{0,40}$")


class SecretError(Exception):
    pass


def target(profile_id: str) -> str:
    if not isinstance(profile_id, str) or not _ID_RE.fullmatch(profile_id):
        raise SecretError("Perfil inválido.")
    return f"{SERVICE}:{profile_id}"


def validate_password(value) -> str:
    # Las contraseñas SQL pueden contener espacios; no se recortan. Sin caracteres de control.
    if not isinstance(value, str) or not value or len(value) > MAX_LEN or any(ord(c) < 32 for c in value):
        raise SecretError("Contraseña vacía, demasiado larga o con caracteres de control.")
    return value


class WindowsSecretStore:
    def __init__(self):
        if sys.platform != "win32":
            raise SecretError("Solo disponible en Windows.")
        import win32cred
        self._cred = win32cred

    def _read(self, profile_id: str):
        try:
            return self._cred.CredRead(target(profile_id), self._cred.CRED_TYPE_GENERIC, 0)
        except SecretError:
            raise
        except Exception as err:
            if getattr(err, "winerror", None) == 1168:
                return None
            raise SecretError(f"No se pudo leer la credencial ({type(err).__name__}).") from None

    def get(self, profile_id: str) -> str | None:
        cred = self._read(profile_id)
        if not cred:
            return None
        blob = cred.get("CredentialBlob") or b""
        return blob.decode("utf-16-le") if isinstance(blob, bytes) else str(blob)

    def info(self, profile_id: str) -> dict:
        cred = self._read(profile_id)
        if not cred:
            return {"present": False, "updated": None}
        written = cred.get("LastWritten")
        return {"present": True, "updated": written.isoformat(timespec="seconds") if written else None}

    def set(self, profile_id: str, value: str) -> None:
        value = validate_password(value)
        try:
            self._cred.CredWrite({"Type": self._cred.CRED_TYPE_GENERIC, "TargetName": target(profile_id),
                                  "UserName": SERVICE, "CredentialBlob": value,
                                  "Comment": "Blue Demon: contraseña de perfil de base de datos",
                                  "Persist": self._cred.CRED_PERSIST_LOCAL_MACHINE}, 0)
        except Exception as err:
            raise SecretError(f"No se pudo guardar la credencial ({type(err).__name__}).") from None

    def delete(self, profile_id: str) -> bool:
        try:
            self._cred.CredDelete(target(profile_id), self._cred.CRED_TYPE_GENERIC, 0)
            return True
        except Exception as err:
            if getattr(err, "winerror", None) == 1168:
                return False
            raise SecretError(f"No se pudo eliminar la credencial ({type(err).__name__}).") from None


class MemorySecretStore:
    """Para pruebas."""

    def __init__(self, values: dict | None = None):
        self.values = dict(values or {})

    def get(self, profile_id):
        target(profile_id)
        return self.values.get(profile_id)

    def info(self, profile_id):
        return {"present": profile_id in self.values, "updated": "2026-01-01T00:00:00" if profile_id in self.values else None}

    def set(self, profile_id, value):
        target(profile_id)
        self.values[profile_id] = validate_password(value)

    def delete(self, profile_id):
        return self.values.pop(profile_id, None) is not None


def password_for(store, profile: dict) -> str | None:
    if profile["authentication"] != "sql_login":
        return None
    try:
        value = store.get(profile["id"])
    except SecretError as err:
        raise ConfigurationError(str(err)) from None
    if not value:
        raise ConfigurationError("Falta la contraseña del perfil; guárdela desde el panel (Bases de datos).")
    return value
