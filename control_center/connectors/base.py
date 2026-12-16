"""Contrato de un conector MCP administrado por el Control Center.

Un conector describe un servidor MCP concreto: sus capacidades (y las variables que las activan), sus
credenciales, las validaciones previas al arranque y cómo lo lanzan los clientes (túnel de ChatGPT, Claude).
El núcleo administrativo (config, vault, processes, app) no contiene datos de ningún servidor en particular.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Connector:
    id: str                          # identificador estable (se usa en rutas de estado y en el almacén)
    display_name: str
    description: str
    project_root: Path               # carpeta del servidor MCP
    python_exe: Path
    server_script: Path
    credential_namespace: str        # prefijo de las credenciales en el Administrador de credenciales
    capabilities: list[dict]         # ver azurebg.py para el formato
    effective_field: dict            # capacidad -> (campo de health_check, valor esperado)
    default_capabilities: dict       # cliente -> [capacidades habilitadas por defecto]
    credentials: dict                # nombre lógico -> {env, label, clients}
    extra_secret_env: tuple = ()     # variables secretas heredadas que nunca deben pasar a los hijos
    never_set_env: tuple = ()        # variables que el panel jamás define (p. ej. ejecución real)
    preflight: list = field(default_factory=list)   # (capacidad|None, [script, args...], códigos OK)
    auth_check: list = field(default_factory=list)  # [script, args...] para «Verificar» bajo demanda
    tunnel_default: dict = field(default_factory=dict)  # {"path": ..., "profile": ...}
    claude_config: Path | None = None   # .mcp.json del proyecto
    claude_server_name: str | None = None
    health_tool: str = "health_check"
    base_scopes: tuple = ()          # permisos de la credencial principal que siempre se necesitan

    def cap(self, key: str) -> dict:
        return {c["key"]: c for c in self.capabilities}[key]

    def required_credentials(self, client: str, caps: list[str]) -> list[str]:
        names = [n for n, meta in self.credentials.items()
                 if client in meta["clients"] and meta.get("required") and not meta.get("override_of")]
        for key in caps:
            names += [n for n in self.cap(key).get("credentials", []) if n not in names]
        return names

    def dependency_warnings(self, caps: list[str]) -> list[str]:
        """Avisos de dependencias entre capacidades; las subclases pueden ampliarlo."""
        return []
