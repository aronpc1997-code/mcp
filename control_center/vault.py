"""Credenciales en el Administrador de credenciales de Windows (DPAPI, por usuario, persistencia local).

Nunca se devuelven valores por HTTP ni se escriben en logs; solo presencia y fecha de actualización.
"""
from __future__ import annotations

import sys
from datetime import datetime

from .connectors import ACTIVE as CONNECTOR

SERVICE = CONNECTOR.credential_namespace
MAX_LEN = 4096

# nombre lógico -> (variable de entorno que recibe el proceso, descripción, clientes): definido por el conector.
CREDENTIALS: dict[str, dict] = CONNECTOR.credentials
# Variables con secretos que nunca deben heredarse del entorno del panel.
SECRET_ENV = sorted({c["env"] for c in CREDENTIALS.values()} | set(CONNECTOR.extra_secret_env))


class VaultError(Exception):
    pass


def validate_secret(name: str, value: str) -> str:
    if name not in CREDENTIALS:
        raise VaultError("Credencial desconocida.")
    if not isinstance(value, str):
        raise VaultError("El valor debe ser texto.")
    value = value.strip()
    if not value or len(value) > MAX_LEN or any(ch.isspace() for ch in value):
        raise VaultError("Valor vacío, demasiado largo o con espacios.")
    return value


def target(name: str) -> str:
    return f"{SERVICE}:{name}"


class WindowsVault:
    """Credenciales genéricas del usuario actual (CRED_PERSIST_LOCAL_MACHINE: no viajan con el perfil móvil)."""

    def __init__(self):
        if sys.platform != "win32":
            raise VaultError("Solo disponible en Windows.")
        import win32cred  # pywin32 (ya instalado en .venv)
        self._cred = win32cred

    def _read(self, name: str):
        try:
            return self._cred.CredRead(target(name), self._cred.CRED_TYPE_GENERIC, 0)
        except Exception as err:  # pywintypes.error 1168 = no existe
            if getattr(err, "winerror", None) == 1168:
                return None
            raise VaultError(f"No se pudo leer la credencial ({type(err).__name__}).") from None

    def get(self, name: str) -> str | None:
        cred = self._read(name)
        if not cred:
            return None
        blob = cred.get("CredentialBlob") or b""
        return blob.decode("utf-16-le") if isinstance(blob, bytes) else str(blob)

    def info(self, name: str) -> dict:
        cred = self._read(name)
        if not cred:
            return {"present": False, "updated": None}
        written = cred.get("LastWritten")
        return {"present": True, "updated": written.isoformat(timespec="seconds") if written else None}

    def set(self, name: str, value: str) -> None:
        value = validate_secret(name, value)
        try:
            self._cred.CredWrite({"Type": self._cred.CRED_TYPE_GENERIC, "TargetName": target(name),
                                  "UserName": SERVICE, "CredentialBlob": value,
                                  "Comment": CREDENTIALS[name]["label"],
                                  "Persist": self._cred.CRED_PERSIST_LOCAL_MACHINE}, 0)
        except Exception as err:
            raise VaultError(f"No se pudo guardar la credencial ({type(err).__name__}).") from None

    def delete(self, name: str) -> bool:
        if name not in CREDENTIALS:
            raise VaultError("Credencial desconocida.")
        try:
            self._cred.CredDelete(target(name), self._cred.CRED_TYPE_GENERIC, 0)
            return True
        except Exception as err:
            if getattr(err, "winerror", None) == 1168:
                return False
            raise VaultError(f"No se pudo borrar la credencial ({type(err).__name__}).") from None


class MemoryVault:
    """Solo para pruebas."""

    def __init__(self, values: dict | None = None):
        self.values = dict(values or {})
        self.updated = {k: datetime(2026, 1, 1).isoformat() for k in self.values}

    def get(self, name):
        return self.values.get(name)

    def info(self, name):
        return {"present": name in self.values, "updated": self.updated.get(name)}

    def set(self, name, value):
        self.values[name] = validate_secret(name, value)
        self.updated[name] = datetime.now().isoformat(timespec="seconds")

    def delete(self, name):
        if name not in CREDENTIALS:
            raise VaultError("Credencial desconocida.")
        return self.values.pop(name, None) is not None


def summary(vault) -> list[dict]:
    out = []
    for name, meta in CREDENTIALS.items():
        try:
            info = vault.info(name)
        except VaultError as err:
            info = {"present": False, "updated": None, "error": str(err)}
        out.append({"name": name, "label": meta["label"], "clients": meta["clients"], **info})
    return out


def secrets_for(vault, client: str, names: list[str]) -> tuple[dict[str, str], list[str]]:
    """Variables de entorno con secretos para un cliente y la lista de credenciales que faltan."""
    env, missing = {}, []
    for name in names:
        value = None
        if client == "claude" and name == "AZURE_DEVOPS_PAT":
            value = vault.get("CLAUDE_AZURE_DEVOPS_PAT")
        value = value or vault.get(name)
        if value:
            env[CREDENTIALS[name]["env"]] = value
        else:
            missing.append(name)
    return env, missing
