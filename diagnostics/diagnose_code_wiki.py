"""Diagnóstico de SOLO LECTURA de la Code Wiki de Créditos Comerciales (no forma parte del MCP).

Pide el PAT con getpass (sin eco). Solo hace GET: metadatos de wikis, estructura de páginas (rutas, sin contenido),
vista previa de la página prod con la política propuesta (sin herramientas de escritura), políticas de la rama
publicada y permisos Git efectivos de la identidad del PAT. Nunca PUT/POST/DELETE.
Salida: consola y %LOCALAPPDATA%\\MCP-LOCAL-AZUREBG\\wiki-diagnostics\\code_wiki.json.
"""
import getpass
import json
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import azure_devops as azdo  # noqa: E402
import azure_wiki as wiki  # noqa: E402
import devops_http  # noqa: E402

PROJECT = "TribuFinanciamiento"
CODE_WIKI = "Wiki Tribu Financiamiento"
TARGET = "/arquitectura/squad creditos comerciales/notificaciones reajuste de tasas"
PROD = TARGET + "/prod"
PREVIEW_CONTENT = "# prod (borrador)\n\nImplementación anterior; pendiente de validar contra producción.\n"
GIT_NAMESPACE = "2e9eb7ed-3c0a-47d4-87c1-0ffdd275fd87"
GIT_BITS = {"GenericRead": 2, "GenericContribute": 4, "PolicyExempt": 128, "PullRequestContribute": 16384}


def _safe(fn, report, key):
    try:
        report[key] = fn()
    except azdo.AzureDevOpsError as err:
        report[key] = {"error_kind": err.kind, "error": str(err)}
    except Exception as err:  # noqa: BLE001 - solo el tipo
        report[key] = {"error_type": type(err).__name__}
    return report[key]


def main() -> int:
    if "--show-input" in sys.argv:
        # Visible a pedido del operador; se borra la pantalla justo después de leerlo.
        pat = input("AZURE_DEVOPS_PAT (VISIBLE mientras escribes; se borrará al pulsar Enter): ").strip()
        os.system("cls" if os.name == "nt" else "clear")
    else:
        pat = getpass.getpass("AZURE_DEVOPS_PAT (no se muestra; lectura de Wiki y Code): ")
    if not pat:
        return 1
    proposed = wiki.WikiPolicy.load(ROOT_DIR / "wiki_policy.codewiki.proposed.json")
    current = wiki.WikiPolicy.load()
    client = wiki.WikiClient(pat, proposed)  # sin store/approver: herramientas de escritura deshabilitadas
    reader = devops_http.DevOpsReadClient(pat, azdo.PAT_ENV)  # transporte GET-only
    pat = None
    report: dict = {}

    raw, _ = client._get_json(PROJECT, ("wiki", "wikis"), api_version=wiki.API_VERSION)
    target = next((w for w in client._values(raw) if w.get("name") == CODE_WIKI), None)
    report["wikis"] = [{k: w.get(k) for k in ("id", "name", "type", "repositoryId", "mappedPath", "versions",
                                               "isDisabled", "projectId")} for w in client._values(raw)]
    if target is None:
        print("[ERROR] No se encontró la wiki", CODE_WIKI)
        _write(report)
        return 2
    meta = next(w for w in client._project_wikis(PROJECT) if w["id"] == target["id"])
    report["write_scope"] = {"current_policy": current.write_scope(meta), "proposed_policy": proposed.write_scope(meta)}

    def structure():
        data, etag = client._page(PROJECT, meta["id"], TARGET, False, "oneLevel", meta["branch"])
        return {"path_returned": data.get("path"), "git_item_path": data.get("gitItemPath"),
                "is_parent": data.get("isParentPage"), "has_etag": bool(etag),
                "sub_pages": [{"path": s.get("path"), "git_item_path": s.get("gitItemPath"),
                               "is_parent": s.get("isParentPage")} for s in data.get("subPages") or []]}
    _safe(structure, report, "target_structure")

    def ancestors():
        out = {}
        for p in ("/arquitectura", "/arquitectura/squad creditos comerciales", TARGET, PROD):
            page, _ = client._page_or_none(PROJECT, meta["id"], p, meta["branch"])
            out[p] = None if page is None else {"path_returned": page.get("path"),
                                                "git_item_path": page.get("gitItemPath")}
        return out
    _safe(ancestors, report, "ancestors")

    def preview():
        r = client.preview_wiki_change(meta["id"], PROD, PREVIEW_CONTENT)
        return {k: r[k] for k in ("wiki", "wiki_type", "branch", "path", "operation", "blockers", "can_publish",
                                  "write_tools_enabled", "current_version")}
    _safe(preview, report, "preview_prod")

    repo, project_id, branch = target.get("repositoryId"), target.get("projectId"), meta["branch"]

    def branch_policies():
        data, _ = reader._get_json(PROJECT, ("git", "policy", "configurations"),
                                   {"repositoryId": repo, "refName": f"refs/heads/{branch}"}, "7.1")
        return [{"type": (p.get("type") or {}).get("displayName"), "enabled": p.get("isEnabled"),
                 "blocking": p.get("isBlocking"), "deleted": p.get("isDeleted")} for p in reader._values(data)]
    _safe(branch_policies, report, "branch_policies")

    def git_permissions():
        token = f"repoV2/{project_id}/{repo}"
        out = {}
        for name, bit in GIT_BITS.items():
            data, _ = reader._get_json(None, ("permissions", GIT_NAMESPACE, str(bit)), {"tokens": token}, "7.1")
            out[name] = (data.get("value") or [None])[0] if isinstance(data, dict) else data
        return out
    _safe(git_permissions, report, "git_permissions_repo_level")

    _write(report)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def _write(report: dict) -> None:
    out = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "MCP-LOCAL-AZUREBG" / "wiki-diagnostics" / "code_wiki.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nReporte: {out}")


def _run() -> int:
    code = 1
    try:
        code = main()
    except azdo.AzureDevOpsError as err:
        print(f"[ERROR] [{err.kind}] {err}")
    except Exception as err:  # noqa: BLE001
        print(f"[ERROR] {type(err).__name__}")
    try:
        input("\nPresiona Enter para cerrar esta ventana...")
    except EOFError:
        pass
    return code


if __name__ == "__main__":
    sys.exit(_run())
