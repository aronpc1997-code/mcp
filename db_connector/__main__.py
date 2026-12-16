"""Prueba de conectividad de un perfil (la usa el panel): python -m db_connector --test <perfil>

Solo login, revisión de privilegios y versión; no lee datos. La contraseña se lee del Administrador de credenciales
dentro de este proceso (nunca por argumentos ni variables de entorno). Imprime una línea JSON sin secretos.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from azure_devops import AzureDevOpsError  # noqa: E402

from db_connector.service import DatabaseService  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "--test":
        print("Uso: python -m db_connector --test <perfil>", file=sys.stderr)
        return 64
    try:
        r = DatabaseService().health_check(argv[1], None, allow_disabled=True)
        out = {"ok": True, "product_version": r.get("product_version"), "edition": r.get("edition"),
               "database": r.get("database"), "least_privilege": r.get("least_privilege"),
               "transport_encryption": r.get("transport_encryption"), "driver": r.get("driver"),
               "warnings": r.get("warnings", [])}
        code = 0
    except AzureDevOpsError as err:
        out, code = {"ok": False, "error_kind": err.kind, "error": str(err)}, 2
    except Exception as err:  # noqa: BLE001
        out, code = {"ok": False, "error_kind": "internal", "error": type(err).__name__}, 2
    print(json.dumps(out, ensure_ascii=False))
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
