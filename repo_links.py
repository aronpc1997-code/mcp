"""Repositorios vinculados a un work item mediante sus vínculos de desarrollo (commits, PR y ramas).

Solo se informan relaciones registradas en Azure Boards cuyo ID de repositorio coincide con un repositorio real
y autorizado del índice de Azure Repos. No se infieren relaciones por nombres, títulos ni ramas parecidas.
El formato vstfs:/// de los vínculos no figura en la documentación oficial revisada: los vínculos que no
encajan con un repositorio conocido se cuentan como no resueltos, nunca se adivinan.
"""
from __future__ import annotations

import re
import urllib.parse
from typing import Any

import azure_boards as boards
import azure_devops as azdo

_ARTIFACT_RE = re.compile(r"^vstfs:///Git/(Commit|PullRequestId|Ref)/(.+)$", re.I)
_GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_CHILD_RE = re.compile(r"/workItems/(\d+)$", re.I)
MAX_CHILDREN = 50
MAX_LINKS_PER_REPO = 20


def parse_artifact(url: Any) -> tuple[str, str, str] | None:
    """(tipo, id de repositorio, referencia) o None si no es un vínculo Git reconocible."""
    match = _ARTIFACT_RE.match(url) if isinstance(url, str) else None
    if not match:
        return None
    parts = urllib.parse.unquote(match.group(2)).split("/", 2)
    if len(parts) != 3 or not _GUID_RE.fullmatch(parts[1]):
        return None
    return match.group(1).lower(), parts[1].lower(), parts[2]


def find_work_item_repositories(boards_client: boards.BoardsClient, repos_client: azdo.AzureDevOpsClient,
                                work_item_id: int, include_children: bool = True) -> dict:
    wid = boards.validate_work_item_id(work_item_id)
    root = boards_client._request("GET", ("wit", "workitems", str(wid)), {"$expand": "relations"})
    boards_client._ensure_item_authorized(root.get("fields") or {})
    items = [root]
    if include_children:
        child_ids = []
        for relation in root.get("relations") or []:
            if isinstance(relation, dict) and relation.get("rel") == "System.LinkTypes.Hierarchy-Forward":
                match = _CHILD_RE.search(str(relation.get("url", "")))
                if match:
                    child_ids.append(int(match.group(1)))
        if child_ids:
            batch = boards_client._request("POST", ("wit", "workitemsbatch"), body={
                "ids": child_ids[:MAX_CHILDREN], "$expand": "relations", "errorPolicy": "omit"})
            allowed = boards_client._authorized_project_names()
            items += [c for c in batch.get("value", []) if isinstance(c, dict)
                      and str((c.get("fields") or {}).get("System.TeamProject", "")).casefold() in allowed]
    index = {r["id"].casefold(): r for r in repos_client._repository_index()}
    found: dict[str, dict] = {}
    unresolved = 0
    for item in items:
        for relation in item.get("relations") or []:
            if not isinstance(relation, dict) or relation.get("rel") != "ArtifactLink":
                continue
            parsed = parse_artifact(relation.get("url"))
            repo = index.get(parsed[1]) if parsed else None
            if not parsed or repo is None:
                unresolved += 1  # formato desconocido o repositorio no autorizado/inaccesible: no se revela
                continue
            kind, _, ref = parsed
            entry = found.setdefault(repo["id"], {"repository": repo["name"], "project": repo["project"],
                                                  "commits": [], "pull_requests": [], "branches": [],
                                                  "linked_from_work_items": []})
            target = {"commit": "commits", "pullrequestid": "pull_requests", "ref": "branches"}[kind]
            value = ref[2:] if kind == "ref" and ref.startswith("GB") else ref
            if value not in entry[target] and len(entry[target]) < MAX_LINKS_PER_REPO:
                entry[target].append(value)
            if item.get("id") not in entry["linked_from_work_items"]:
                entry["linked_from_work_items"].append(item.get("id"))
    fields = root.get("fields") or {}
    redactions = boards._Redactions()
    return {
        "work_item_id": wid,
        "title": redactions.clean(fields.get("System.Title"), boards.MAX_TITLE_CHARS)[0],
        "type": fields.get("System.WorkItemType"),
        "work_items_scanned": len(items),
        "repositories": sorted(found.values(), key=lambda r: (r["project"], r["repository"])),
        "unresolved_links": unresolved,
        "note": ("Solo vínculos de desarrollo (commits, PR y ramas) registrados en Azure Boards para el work item"
                 + (" y sus hijos" if include_children else "") + ". No se infieren relaciones por nombre. "
                 "Ramas: se elimina el prefijo 'GB' del vínculo (formato no documentado oficialmente)."),
    }
