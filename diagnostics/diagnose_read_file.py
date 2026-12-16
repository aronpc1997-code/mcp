"""Diagnóstico de solo lectura para read_file (no forma parte del servidor).

Ejecuta, en un proceso aislado y con un PAT tecleado por el operador (getpass, sin eco), tres capas:
  A. REST de Azure DevOps (mismas URL/headers que read_file).
  B. Cliente Python AzureDevOpsClient.read_file.
  C. Servidor MCP por stdio (server.py hijo, como lo arranca el túnel).
Además busca la ruta de OperacionesController.cs en el mismo repositorio.

Nunca imprime el PAT ni el contenido del archivo: solo estados, tipos, tamaños, hashes y claves.
Solo usa GET. No toca el túnel activo ni su proceso.
"""
import asyncio
import getpass
import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import azure_devops as azdo  # noqa: E402

PROJECT = "MicrosComposite"
REPOSITORY = "productos-creditos"
PATH = ("/bg.micros.composite.creditos/src/bg.micros.composite.creditos.api/Controllers/v2/"
        "ReferenciaBancariaController.cs")
EXPECTED = "ReferenciaBancariaController"
SEARCH_NAME = "operacionescontroller.cs"
CREDENTIAL_VARS = ("CONTROL_PLANE_API_KEY", "SONAR_TOKEN", *azdo.LEGACY_PAT_ENVS, azdo.PAT_ENV)


def digest(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()[:16]


def section(title: str) -> None:
    print(f"\n=== {title} ===")


def phase_a(client: azdo.AzureDevOpsClient) -> None:
    section("A. REST Azure DevOps")
    p, repo, name = client._target(REPOSITORY, PROJECT)
    print("repositorio resuelto:", name, "| proyecto:", p)
    meta_q = {"path": PATH, "includeContentMetadata": "true", "$format": "json"}
    content_q = {"path": PATH, "$format": "octetStream", "download": "false"}
    for label, query, accept in (("metadatos", meta_q, "application/json"),
                                 ("contenido", content_q, "application/octet-stream")):
        url = client._url(("repositories", repo, "items"), query, p)
        print(f"[{label}] endpoint: {url.split('?')[0].replace(repo, '<repo-id>')}  params: {sorted(query)}")
        headers = {"Authorization": client._auth_header, "Accept": accept,
                   "User-Agent": "MCP-LOCAL-AZUREBG/diagnostico", "X-TFS-FedAuthRedirect": "Suppress"}
        r = azdo.urllib_transport(url, headers, 30, azdo.MAX_FILE_BYTES)
        body = r.body
        print(f"[{label}] HTTP {r.status} | content-type: {r.headers.get('content-type')} | bytes: {len(body)}")
        if label == "metadatos":
            try:
                meta = json.loads(body.decode("utf-8"))
                print("[metadatos] claves:", sorted(meta) if isinstance(meta, dict) else type(meta).__name__)
                if isinstance(meta, dict):
                    print("[metadatos] gitObjectType:", meta.get("gitObjectType"), "| isFolder:", meta.get("isFolder"),
                          "| contentMetadata:", {k: v for k, v in (meta.get("contentMetadata") or {}).items()
                                                 if k in ("encoding", "isBinary", "isImage", "contentType", "extension")})
            except Exception as err:  # noqa: BLE001
                print("[metadatos] JSON no válido:", type(err).__name__)
        else:
            print("[contenido] BOM utf-8:", body.startswith(b"\xef\xbb\xbf"),
                  "| BOM utf-16:", body.startswith((b"\xff\xfe", b"\xfe\xff")), "| NUL:", b"\x00" in body)
            for enc in ("utf-8-sig", "cp1252"):
                try:
                    body.decode(enc)
                    print(f"[contenido] decodifica como {enc}: sí")
                except UnicodeDecodeError as err:
                    print(f"[contenido] decodifica como {enc}: NO (byte 0x{body[err.start]:02x} en posición {err.start})")
            print("[contenido] sha256[:16]:", digest(body))


def phase_b(client: azdo.AzureDevOpsClient) -> str | None:
    section("B. Cliente Python read_file")
    try:
        result = client.read_file(PATH, REPOSITORY, project=PROJECT)
    except azdo.AzureDevOpsError as err:
        print("EXCEPCIÓN controlada:", type(err).__name__, f"[{err.kind}]", err)
        return None
    except Exception as err:  # noqa: BLE001
        print("EXCEPCIÓN NO controlada:", type(err).__name__)
        return None
    content = result.get("content")
    print("tipo:", type(result).__name__, "| claves:", sorted(result))
    print("encoding:", result.get("encoding"), "| size_bytes:", result.get("size_bytes"),
          "| redactions:", result.get("redactions"))
    print("content: tipo", type(content).__name__, "| caracteres:", len(content or ""),
          "| líneas:", (content or "").count("\n") + 1, "| contiene clase esperada:", EXPECTED in (content or ""),
          "| sha256[:16]:", digest(content or ""))
    return content


async def phase_c(pat: str, expected_content: str | None) -> None:
    section("C. Servidor MCP por stdio (proceso aislado)")
    from mcp import Client, StdioServerParameters
    env = {k: v for k, v in os.environ.items() if k not in CREDENTIAL_VARS and not k.startswith("AZDO_")}
    env.update({azdo.PAT_ENV: pat, "AZDO_ENABLE_READ_FILE": "1", azdo.MULTI_PROJECT_ENV: "1"})
    params = StdioServerParameters(command=sys.executable, args=[str(ROOT / "server.py")], env=env, cwd=str(ROOT))
    async with Client(params) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
        print("read_file registrado:", "read_file" in tools)
        r = await client.call_tool("read_file", {"path": PATH, "repository": REPOSITORY, "project": PROJECT})
    print("is_error:", r.is_error, "| structured_content:", "presente" if r.structured_content else r.structured_content)
    for i, block in enumerate(r.content):
        text = getattr(block, "text", None)
        print(f"bloque {i}: tipo {block.type} | caracteres {len(text or '')}")
        if r.is_error:
            print("  mensaje de error:", text)
            continue
        try:
            payload = json.loads(text or "")
        except ValueError:
            print("  el texto no es JSON")
            continue
        content = payload.get("content") if isinstance(payload, dict) else None
        print("  JSON claves:", sorted(payload) if isinstance(payload, dict) else type(payload).__name__,
              "| content caracteres:", len(content or ""), "| igual a capa B:",
              None if expected_content is None else content == expected_content)
    wire = json.dumps(r.model_dump(mode="json", by_alias=True, exclude_none=True), ensure_ascii=False)
    print("tamaño serializado del resultado MCP (caracteres):", len(wire))


def find_operaciones(client: azdo.AzureDevOpsClient) -> None:
    section("D. Ubicación de OperacionesController.cs")
    p, repo, _ = client._target(REPOSITORY, PROJECT)
    query = {"scopePath": "/", "recursionLevel": "Full", "$format": "json"}
    try:
        data = client._json(client._get(("repositories", repo, "items"), query, project=p))
    except azdo.AzureDevOpsError as err:
        print("no se pudo listar:", f"[{err.kind}]", err)
        return
    hits = [i.get("path") for i in data.get("value", []) if isinstance(i, dict)
            and str(i.get("path", "")).rsplit("/", 1)[-1].casefold() == SEARCH_NAME]
    print("coincidencias:", hits or "ninguna en este repositorio")


def main() -> int:
    pat = getpass.getpass("AZURE_DEVOPS_PAT (no se muestra): ")
    if not pat:
        print("Sin PAT; nada que hacer.")
        return 1
    try:
        client = azdo.AzureDevOpsClient(pat, policy=azdo.ReposPolicy.load())
        try:
            phase_a(client)
        except azdo.AzureDevOpsError as err:
            print("fallo controlado:", f"[{err.kind}]", err)
        content = phase_b(client)
        asyncio.run(phase_c(pat, content))
        find_operaciones(client)
    finally:
        pat = None  # noqa: F841
    return 0


if __name__ == "__main__":
    sys.exit(main())
