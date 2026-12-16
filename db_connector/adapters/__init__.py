"""Adaptadores por motor. Cada adaptador expone: metadata() (cliente de catálogo) y data_session(database, work).

Para agregar un motor: crear el módulo, registrarlo aquí y añadir su nombre a profiles.ENGINES.
"""
from __future__ import annotations

from .sqlserver import SqlServerAdapter

REGISTRY = {"sqlserver": SqlServerAdapter}


def create(profile: dict, password: str | None, **kwargs):
    return REGISTRY[profile["engine"]](profile, password, **kwargs)
