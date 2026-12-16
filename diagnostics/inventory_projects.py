"""Spike: inventario por proyecto de la organización Azure DevOps (SOLO LECTURA, no forma parte del MCP).

Por proyecto recoge solo metadatos: repositorios, pipelines, wikis y equipos (nombres y conteos).
No lee contenido de archivos, work items, commits, miembros de equipos ni logs.
Usa el transporte GET-only del proyecto: nunca PUT/POST/PATCH/DELETE.
Pide el PAT con getpass (o --show-input: visible y se borra la pantalla al pulsar Enter).
Salida: %LOCALAPPDATA%\\MCP-LOCAL-AZUREBG\\inventory\\inventory.json e inventory.md
"""
import getpass
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import azure_devops as azdo  # noqa: E402
import devops_http  # noqa: E402

MAX_PAGES = 50  # límite de seguridad por colección
PAGE = 100


def _paged(reader, project, segments, api_version="7.1", top_param="$top", skip_mode=False):
    """Recorre continuationToken (o $skip) con un tope de páginas."""
    items, token, skip = [], None, 0
    for _ in range(MAX_PAGES):
        query = {top_param: PAGE}
        if skip_mode:
            query["$skip"] = skip
        elif token:
            query["continuationToken"] = token
        data, headers = reader._get_json(project, segments, query, api_version)
        page = reader._values(data)
        items.extend(page)
        if skip_mode:
            if len(page) < PAGE:
                return items, False
            skip += PAGE
        else:
            token = headers.get("x-ms-continuationtoken") or None
            if not token:
                return items, False
    return items, True  # truncado


def _safe(fn):
    try:
        return fn()
    except azdo.AzureDevOpsError as err:
        return {"error_kind": err.kind, "error": str(err)}
    except Exception as err:  # noqa: BLE001 - solo el tipo, nunca el detalle
        return {"error_type": type(err).__name__}


def inventory(reader) -> dict:
    projects, truncated = _paged(reader, None, ("projects",), skip_mode=True)
    report = {"organization": azdo.ORGANIZATION, "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "projects_truncated": truncated, "projects": []}
    for p in sorted(projects, key=lambda x: (x.get("name") or "").lower()):
        name, pid = p.get("name"), p.get("id")
        entry = {"name": name, "id": pid, "state": p.get("state"), "visibility": p.get("visibility"),
                 "last_update": p.get("lastUpdateTime")}

        def repos():
            data, _ = reader._get_json(name, ("git", "repositories"), None, "7.1")
            return [{"name": r.get("name"), "default_branch": r.get("defaultBranch"), "size_bytes": r.get("size"),
                     "disabled": bool(r.get("isDisabled"))}
                    for r in sorted(reader._values(data), key=lambda r: (r.get("name") or "").lower())]

        def pipelines():
            items, cut = _paged(reader, name, ("pipelines",))
            return {"truncated": cut, "items": sorted(({"name": x.get("name"), "folder": x.get("folder")}
                                                       for x in items), key=lambda x: ((x["folder"] or ""), x["name"] or ""))}

        def wikis():
            data, _ = reader._get_json(name, ("wiki", "wikis"), None, "7.1")
            return [{"name": w.get("name"), "type": w.get("type"),
                     "branches": [v.get("version") for v in w.get("versions") or []]} for w in reader._values(data)]

        def teams():
            items, cut = _paged(reader, None, ("projects", pid, "teams"), "7.1", skip_mode=True)
            return {"truncated": cut, "items": sorted(t.get("name") for t in items if t.get("name"))}

        entry["repositories"] = _safe(repos)
        entry["pipelines"] = _safe(pipelines)
        entry["wikis"] = _safe(wikis)
        entry["teams"] = _safe(teams)
        report["projects"].append(entry)
    return report


def _count(value, key=None):
    if isinstance(value, dict) and ("error_kind" in value or "error_type" in value):
        return "error"
    items = value.get(key) if key else value
    return len(items) if isinstance(items, list) else "?"


def to_markdown(report: dict) -> str:
    lines = [f"# Inventario Azure DevOps — {report['organization']}", "",
             f"Generado: {report['generated_at']} (solo metadatos, solo lectura)", "",
             "| Proyecto | Estado | Repos | Pipelines | Wikis | Equipos |", "|---|---|---|---|---|---|"]
    for p in report["projects"]:
        lines.append(f"| {p['name']} | {p['state']} | {_count(p['repositories'])} | "
                     f"{_count(p['pipelines'], 'items')} | {_count(p['wikis'])} | {_count(p['teams'], 'items')} |")
    for p in report["projects"]:
        lines += ["", f"## {p['name']}"]
        if isinstance(p["repositories"], list):
            lines.append("**Repositorios:** " + (", ".join(
                f"{r['name']}{' (deshabilitado)' if r['disabled'] else ''}" for r in p["repositories"]) or "ninguno"))
        if isinstance(p["pipelines"], dict) and "items" in p["pipelines"]:
            lines.append(f"**Pipelines:** {len(p['pipelines']['items'])}")
        if isinstance(p["wikis"], list):
            lines.append("**Wikis:** " + (", ".join(f"{w['name']} ({w['type']})" for w in p["wikis"]) or "ninguna"))
        if isinstance(p["teams"], dict) and "items" in p["teams"]:
            lines.append("**Equipos:** " + (", ".join(p["teams"]["items"]) or "ninguno"))
    return "\n".join(lines) + "\n"


def output_dir() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "MCP-LOCAL-AZUREBG" / "inventory"


def main() -> int:
    if "--show-input" in sys.argv:
        pat = input("AZURE_DEVOPS_PAT (VISIBLE mientras escribes; se borrará al pulsar Enter): ").strip()
        os.system("cls" if os.name == "nt" else "clear")
    else:
        pat = getpass.getpass("AZURE_DEVOPS_PAT (no se muestra): ").strip()
    if not pat:
        print("[ERROR] No se ingresó PAT.")
        return 1
    reader = devops_http.DevOpsReadClient(pat, azdo.PAT_ENV)  # transporte GET-only
    pat = None
    print("Recolectando inventario (solo lectura)...")
    report = inventory(reader)
    out = output_dir()
    out.mkdir(parents=True, exist_ok=True)
    (out / "inventory.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "inventory.md").write_text(to_markdown(report), encoding="utf-8")
    errors = sum(1 for p in report["projects"] for k in ("repositories", "pipelines", "wikis", "teams")
                 if _count(p[k], "items" if k in ("pipelines", "teams") else None) == "error")
    status = {"result": "ok", "projects": len(report["projects"]), "section_errors": errors}
    (out / "status.json").write_text(json.dumps(status), encoding="utf-8")
    print(f"Proyectos: {len(report['projects'])} | secciones con error: {errors}")
    print(f"Reporte: {out}")
    return 0


def _run() -> int:
    code, status = 1, None
    try:
        code = main()
    except azdo.AzureDevOpsError as err:
        status = {"result": "error", "error_kind": err.kind}
        print(f"[ERROR] [{err.kind}] {err}")
    except Exception as err:  # noqa: BLE001
        status = {"result": "error", "error_type": type(err).__name__}
        print(f"[ERROR] {type(err).__name__}")
    if status:
        out = output_dir()
        out.mkdir(parents=True, exist_ok=True)
        (out / "status.json").write_text(json.dumps(status), encoding="utf-8")
    try:
        input("\nPresiona Enter para cerrar esta ventana...")
    except EOFError:
        pass
    return code


if __name__ == "__main__":
    sys.exit(_run())
