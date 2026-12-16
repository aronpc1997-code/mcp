"""Registro de conectores MCP. Para agregar otro servidor: crear un módulo con un `CONNECTOR` (ver base.py)
y registrarlo aquí. El conector activo se elige con la variable MCP_CC_CONNECTOR (por defecto, el primero)."""
from __future__ import annotations

import os

from .azurebg import CONNECTOR as AZUREBG
from .base import Connector

REGISTRY: dict[str, Connector] = {AZUREBG.id: AZUREBG}
DEFAULT_ID = AZUREBG.id


def get(connector_id: str | None = None) -> Connector:
    key = connector_id or os.environ.get("MCP_CC_CONNECTOR") or DEFAULT_ID
    if key not in REGISTRY:
        raise KeyError(f"Conector desconocido: {key}")
    return REGISTRY[key]


def catalog() -> list[dict]:
    return [{"id": c.id, "name": c.display_name, "description": c.description,
             "capabilities": len(c.capabilities)} for c in REGISTRY.values()]


ACTIVE = get()
