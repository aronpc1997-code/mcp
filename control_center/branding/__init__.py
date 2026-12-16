"""Identidad del producto (Blue Demon MCP Control Center). Sin lógica administrativa ni datos de conectores.

Para cambiar la marca basta con editar brand.json y reemplazar los archivos de assets/.
"""
from __future__ import annotations

import json
from pathlib import Path

BRAND_DIR = Path(__file__).resolve().parent
ASSETS_DIR = BRAND_DIR / "assets"
ASSET_TYPES = {".png": "image/png", ".svg": "image/svg+xml"}


def load_brand() -> dict:
    data = json.loads((BRAND_DIR / "brand.json").read_text(encoding="utf-8"))
    return {k: data.get(k) for k in ("product_name", "short_name", "company", "tagline", "colors", "contact", "assets")}


def asset_path(name: str) -> Path | None:
    """Ruta de un recurso de marca permitido (solo archivos de assets/, sin subcarpetas)."""
    if not name or "/" in name or "\\" in name or name.startswith("."):
        return None
    path = ASSETS_DIR / name
    if path.suffix.lower() not in ASSET_TYPES or not path.is_file():
        return None
    return path
