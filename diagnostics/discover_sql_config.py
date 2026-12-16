"""Descubrimiento de configuración SQL en los repositorios del ecosistema Buró (solo lectura, no forma parte del MCP).

Pide el PAT con getpass (sin eco), busca archivos *.config en los repositorios indicados y extrae de las cadenas de
conexión SOLO: servidor, instancia/puerto, base, tipo de autenticación, presencia (sí/no) de usuario y contraseña,
Encrypt y TrustServerCertificate. Nunca imprime ni guarda contraseñas, usuarios ni cadenas completas.
Además busca referencias a los procedimientos del spike en archivos .cs/.vb/.config (solo ruta y nombre).
Salida: resumen en consola y JSON en %LOCALAPPDATA%\\MCP-LOCAL-AZUREBG\\sql\\discovery.json.
"""
import getpass
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import azure_devops as azdo  # noqa: E402

REPOS = ("buro-interfase-be", "buro-administrador-desktop-fe", "buro-carga-win-prc", "buro-peorcalificacion-win-prc",
         "buro-riskdia-win-prc")
SPS = ("buro_consulta_datos_inf_p", "buro_consulta_datos_inf_p_2", "BURO_ControlProcesosArchivos",
       "b_val_pck1_Inserta_informacion_crediticia", "reg_inf_cred_bg_inserta_buro_deudor_score_bg",
       "BURO_PROCESA_INFORMACION_PEOR_CALIFICACION", "pr_buro_control_generacion", "buro_dml_parametros_buro",
       "sp_BG_consulta_score_host", "BURO_ACTUALIZA_SCORECARD")
CONFIG_RE = re.compile(r"(?i)(^|/)(web|app)(\.[\w\-]+)?\.config$|\.exe\.config$|(^|/)connectionstrings?\.config$")
CODE_RE = re.compile(r"(?i)\.(cs|vb|config|xml|sql)$")
ADD_RE = re.compile(r"<add\b[^>]*>", re.I | re.S)
ATTR_RE = re.compile(r'(\w+)\s*=\s*"([^"]*)"')
MAX_CODE_FILES = 400
# Base y servidor indicados por el usuario: se reporta dónde aparecen (archivo y línea), nunca la línea.
TARGETS = ("BG_BURO_RESP", "BG_BURO", "172.26.61.18", "TGYEWPROCDB01", "4433")


def parse_connection(cs: str) -> dict:
    parts = {}
    for chunk in cs.split(";"):
        if "=" in chunk:
            k, v = chunk.split("=", 1)
            parts[k.strip().lower().replace(" ", "")] = v.strip()
    server = parts.get("datasource") or parts.get("server") or parts.get("address") or parts.get("addr")
    port = instance = None
    host = server
    if server:
        host = re.sub(r"^tcp:", "", server, flags=re.I)
        if "," in host:
            host, port = host.split(",", 1)
        if "\\" in host:
            host, instance = host.split("\\", 1)
    integrated = (parts.get("integratedsecurity", "").lower() in ("true", "sspi", "yes")
                  or parts.get("trusted_connection", "").lower() in ("true", "yes"))
    user_present = bool(parts.get("userid") or parts.get("uid") or parts.get("user"))
    password_present = bool(parts.get("password") or parts.get("pwd"))
    return {"host": host, "instance": instance, "port": port,
            "database": parts.get("initialcatalog") or parts.get("database"),
            "authentication": "windows_integrated" if integrated else ("sql_login" if user_present else "no_determinada"),
            "user_present": user_present, "password_present": password_present,
            "encrypt": parts.get("encrypt"), "trust_server_certificate": parts.get("trustservercertificate"),
            "provider": parts.get("provider"), "placeholder": bool(server and re.search(r"[#{$]|__", server))}


def environment_of(path: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    for env, keys in (("produccion", ("prod", "prd", "release", "produccion")), ("calidad", ("qa", "uat", "calidad", "cert")),
                      ("desarrollo", ("dev", "debug", "desa", "local"))):
        if any(k in name for k in keys):
            return env
    return "base (sin transformación)"


def main() -> int:
    pat = getpass.getpass("AZURE_DEVOPS_PAT (no se muestra; solo lectura de repositorios): ")
    if not pat:
        print("Sin PAT; nada que hacer.")
        return 1
    os.environ[azdo.MULTI_PROJECT_ENV] = "1"
    client = azdo.AzureDevOpsClient(pat, policy=azdo.ReposPolicy.load())
    pat = None
    report = {"connections": [], "sp_references": [], "target_references": [], "repositories": {}}
    index = {r["name"].casefold(): r for r in client._repository_index()}
    for repo in REPOS:
        meta = index.get(repo.casefold())
        if not meta:
            report["repositories"][repo] = "no encontrado o sin acceso"
            print(f"[WARN] {repo}: no encontrado o sin acceso")
            continue
        project, repo_id = meta["project"], meta["id"]
        try:
            items = client._json(client._get(("repositories", repo_id, "items"),
                                             {"scopePath": "/", "recursionLevel": "Full", "$format": "json"},
                                             project=project)).get("value", [])
        except azdo.AzureDevOpsError as err:
            report["repositories"][repo] = f"error [{err.kind}]"
            print(f"[WARN] {repo}: [{err.kind}] {err}")
            continue
        files = [i["path"] for i in items if isinstance(i, dict) and not i.get("isFolder") and isinstance(i.get("path"), str)]
        configs = [f for f in files if CONFIG_RE.search(f)]
        report["repositories"][repo] = {"project": project, "default_branch": meta["default_branch"],
                                        "files": len(files), "config_files": configs}
        print(f"[INFO] {repo} ({project}): {len(files)} archivos, {len(configs)} .config")
        for path in configs:
            try:
                text = client.read_file(path, repo, project=project)["content"]
            except azdo.AzureDevOpsError as err:
                print(f"[WARN]   {path}: [{err.kind}]")
                continue
            for tag in ADD_RE.findall(text):
                attrs = {k.lower(): v for k, v in ATTR_RE.findall(tag)}
                cs = attrs.get("connectionstring")
                if cs is None and re.search(r"(?i)(server|data source)\s*=", attrs.get("value", "")):
                    cs = attrs["value"]
                if not cs:
                    continue
                entry = {"repository": repo, "file": path, "name": attrs.get("name") or attrs.get("key"),
                         "environment": environment_of(path), "transform": "xdt:" in tag.lower(),
                         **parse_connection(cs)}
                report["connections"].append(entry)
        code = [f for f in files if CODE_RE.search(f)][:MAX_CODE_FILES]
        for path in code:
            try:
                text = client.read_file(path, repo, project=project)["content"]
            except azdo.AzureDevOpsError:
                continue
            found = [sp for sp in SPS if re.search(rf"\b{re.escape(sp)}\b", text, re.I)]
            if found:
                report["sp_references"].append({"repository": repo, "file": path, "procedures": found})
            for line_no, line in enumerate(text.splitlines(), 1):
                hits = [t for t in TARGETS if re.search(rf"\b{re.escape(t)}\b", line, re.I)]
                if hits:  # solo ruta, línea y término; nunca el contenido de la línea
                    report["target_references"].append({"repository": repo, "file": path, "line": line_no,
                                                        "terms": hits})
    out = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "MCP-LOCAL-AZUREBG" / "sql" / "discovery.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n=== Conexiones (sin credenciales) ===")
    for c in report["connections"]:
        print(f"- {c['repository']} | {c['file']} | {c['name']} | {c['environment']} | host={c['host']} "
              f"instancia={c['instance']} puerto={c['port']} base={c['database']} auth={c['authentication']} "
              f"encrypt={c['encrypt']} trustcert={c['trust_server_certificate']} placeholder={c['placeholder']}")
    print(f"\n=== Referencias a SP del spike: {len(report['sp_references'])} archivos ===")
    print(f"=== Referencias a base/servidor objetivo: {len(report['target_references'])} líneas ===")
    print(f"\nReporte: {out}")
    return 0


def _status_path() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "MCP-LOCAL-AZUREBG" / "sql" / "discovery_status.json"


def _run() -> int:
    """Ejecuta main(), registra el resultado (sin mensajes que puedan contener datos) y mantiene la ventana abierta."""
    status = {"result": "error", "error_type": None, "error_kind": None}
    code = 1
    try:
        code = main()
        status["result"] = "ok" if code == 0 else f"exit {code}"
    except azdo.AzureDevOpsError as err:
        status.update(error_type=type(err).__name__, error_kind=getattr(err, "kind", None))
        print(f"[ERROR] [{status['error_kind']}] {err}")
    except Exception as err:  # noqa: BLE001 - solo se registra el tipo, nunca el mensaje
        status["error_type"] = type(err).__name__
        print(f"[ERROR] {type(err).__name__}")
    path = _status_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(status, ensure_ascii=False), encoding="utf-8")
    try:
        input("\nPresiona Enter para cerrar esta ventana...")
    except EOFError:
        pass
    return code


if __name__ == "__main__":
    sys.exit(_run())
