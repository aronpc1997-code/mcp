"""Spike: inventario de ramas por usuario de un proyecto (SOLO LECTURA, base para una limpieza posterior).

Por cada repositorio habilitado del proyecto recoge:
  - refs/heads con su creador (displayName) y si está bloqueada,
  - estadísticas de rama vs. la rama por defecto (ahead/behind, último commit: autor y fecha),
  - si la rama tiene políticas de rama (protegida).
Clasifica cada rama: default, protegida, fusionada (0 commits adelante), inactiva (> N días) o activa.
No guarda correos ni contenido de código. Solo GET (transporte GET-only): no borra ni modifica nada.
Salida: %LOCALAPPDATA%\\MCP-LOCAL-AZUREBG\\inventory\\branches_<proyecto>.{json,csv,md}
Uso: python inventory_branches.py [--project TribuFinanciamiento] [--stale-days 90] [--show-input]
"""
import csv
import getpass
import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import azure_devops as azdo  # noqa: E402
import devops_http  # noqa: E402
from inventory_projects import _paged, _safe, output_dir  # noqa: E402

DEFAULT_PROJECT = "TribuFinanciamiento"
UNKNOWN = "(desconocido)"


def _arg(name, default):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv[:-1] else default


def _parse_date(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _protected_refs(reader, project):
    """{(repositoryId|None, refName)} con políticas activas (refName None = todo el repo)."""
    configs, _ = _paged(reader, project, ("policy", "configurations"))
    out = set()
    for c in configs:
        if not c.get("isEnabled") or c.get("isDeleted"):
            continue
        for scope in (c.get("settings") or {}).get("scope") or []:
            out.add((scope.get("repositoryId"), scope.get("refName"), scope.get("matchKind") or "Exact"))
    return out


def _is_protected(protected, repo_id, ref):
    for repo, name, kind in protected:
        if repo not in (None, repo_id):
            continue
        if name is None or (kind.lower() == "prefix" and ref.startswith(name)) or ref == name:
            return True
    return False


def classify(row, stale_days):
    if row["is_default"]:
        return "default"
    if row["protected"] or row["locked"]:
        return "protegida"
    if row["ahead"] == 0:
        return "fusionada"
    if row["days_inactive"] is not None and row["days_inactive"] > stale_days:
        return "inactiva"
    return "activa"


def branch_inventory(reader, project, stale_days=90, now=None):
    now = now or datetime.now(timezone.utc)
    data, _ = reader._get_json(project, ("git", "repositories"), None, "7.1")
    repos = sorted(reader._values(data), key=lambda r: (r.get("name") or "").lower())
    protected = _safe(lambda: _protected_refs(reader, project))
    protected_ok = isinstance(protected, set)
    report = {"project": project, "generated_at": now.isoformat(timespec="seconds"), "stale_days": stale_days,
              "policies_checked": protected_ok, "repositories": [], "branches": []}
    for repo in repos:
        name, rid = repo.get("name"), repo.get("id")
        default = repo.get("defaultBranch")
        info = {"name": name, "default_branch": default, "disabled": bool(repo.get("isDisabled"))}
        report["repositories"].append(info)
        if info["disabled"]:
            info["skipped"] = "deshabilitado"
            continue

        def collect():
            refs, cut = _paged(reader, project, ("git", "repositories", rid, "refs"), "7.1")
            refs = [r for r in refs if str(r.get("name", "")).startswith("refs/heads/")]
            stats = {}
            if default:
                raw, _ = reader._get_json(project, ("git", "repositories", rid, "stats", "branches"), None, "7.1")
                stats = {s.get("name"): s for s in reader._values(raw)}
            return refs, cut, stats

        result = _safe(collect)
        if isinstance(result, dict):
            info["error"] = result
            continue
        refs, cut, stats = result
        info["branches"], info["refs_truncated"] = len(refs), cut
        for ref in refs:
            full = ref["name"]
            short = full[len("refs/heads/"):]
            st = stats.get(short) or {}
            commit = st.get("commit") or {}
            author = commit.get("author") or {}
            when = _parse_date((commit.get("committer") or {}).get("date") or author.get("date"))
            row = {"repository": name, "branch": short,
                   "creator": ((ref.get("creator") or {}).get("displayName")) or UNKNOWN,
                   "last_commit_author": author.get("name") or UNKNOWN,
                   "last_commit_date": when.date().isoformat() if when else None,
                   "days_inactive": (now - when).days if when else None,
                   "ahead": st.get("aheadCount"), "behind": st.get("behindCount"),
                   "is_default": full == default,
                   "locked": bool(ref.get("isLocked")),
                   "protected": protected_ok and _is_protected(protected, rid, full)}
            row["status"] = classify(row, stale_days)
            report["branches"].append(row)
    return report


def by_user(report):
    users = defaultdict(lambda: defaultdict(int))
    for b in report["branches"]:
        u = users[b["creator"]]
        u["total"] += 1
        u[b["status"]] += 1
    return dict(sorted(((k, dict(v)) for k, v in users.items()), key=lambda kv: -kv[1]["total"]))


STATUSES = ("fusionada", "inactiva", "activa", "protegida", "default")


def to_markdown(report):
    totals = defaultdict(int)
    for b in report["branches"]:
        totals[b["status"]] += 1
    lines = [f"# Ramas por usuario — {report['project']}", "",
             f"Generado: {report['generated_at']} · inactiva = más de {report['stale_days']} días sin commits ·"
             f" políticas revisadas: {'sí' if report['policies_checked'] else 'NO'}", "",
             "Totales: " + ", ".join(f"{s} {totals[s]}" for s in STATUSES) + f" · total {len(report['branches'])}",
             "", "| Creador | Total | " + " | ".join(s.capitalize() for s in STATUSES) + " |",
             "|---|---|" + "---|" * len(STATUSES)]
    for user, counts in by_user(report).items():
        lines.append(f"| {user} | {counts['total']} | " + " | ".join(str(counts.get(s, 0)) for s in STATUSES) + " |")
    errors = [r for r in report["repositories"] if r.get("error")]
    if errors:
        lines += ["", "## Repositorios con error", *(f"- {r['name']}: {r['error']}" for r in errors)]
    return "\n".join(lines) + "\n"


def write_outputs(report, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    stem = f"branches_{report['project']}"
    (out / f"{stem}.json").write_text(json.dumps({**report, "by_user": by_user(report)}, ensure_ascii=False,
                                                 indent=2), encoding="utf-8")
    (out / f"{stem}.md").write_text(to_markdown(report), encoding="utf-8")
    fields = ["repository", "branch", "creator", "last_commit_author", "last_commit_date", "days_inactive",
              "ahead", "behind", "status", "is_default", "protected", "locked"]
    with open(out / f"{stem}.csv", "w", newline="", encoding="utf-8-sig") as fh:  # BOM para Excel
        writer = csv.DictWriter(fh, fieldnames=fields, delimiter=";", extrasaction="ignore")
        writer.writeheader()
        writer.writerows(sorted(report["branches"], key=lambda b: (b["creator"].lower(), b["repository"].lower(),
                                                                    b["branch"].lower())))
    return out / stem


def main() -> int:
    project = _arg("--project", DEFAULT_PROJECT)
    stale_days = int(_arg("--stale-days", "90"))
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
    print(f"Inventario de ramas de {project} (solo lectura); puede tardar unos minutos...")
    report = branch_inventory(reader, project, stale_days)
    stem = write_outputs(report, output_dir())
    errors = sum(1 for r in report["repositories"] if r.get("error"))
    status = {"result": "ok", "project": project, "branches": len(report["branches"]),
              "repos": len(report["repositories"]), "repo_errors": errors, "policies_checked": report["policies_checked"]}
    (output_dir() / "branches_status.json").write_text(json.dumps(status), encoding="utf-8")
    print(f"Ramas: {len(report['branches'])} | repos: {len(report['repositories'])} | repos con error: {errors}")
    print(f"Reporte: {stem}.csv / .md / .json")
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
        output_dir().mkdir(parents=True, exist_ok=True)
        (output_dir() / "branches_status.json").write_text(json.dumps(status), encoding="utf-8")
    try:
        input("\nPresiona Enter para cerrar esta ventana...")
    except EOFError:
        pass
    return code


if __name__ == "__main__":
    sys.exit(_run())
