# Blue Demon MCP Control Center — diagnóstico y diseño

Producto de BLUE DEMON – Support Technology para administrar servidores MCP locales en `http://127.0.0.1:4321`.
La primera integración es MCP-LOCAL-AZUREBG. El panel no reemplaza el arranque manual: `start-mcp.ps1` y la
conexión de Claude siguen funcionando igual.

## 0. Capas del producto

| Capa | Carpeta | Contenido | Pertenece a |
|---|---|---|---|
| Identidad | `control_center/branding/` | `brand.json` (nombre, colores), `assets/` (logotipo, emblema, favicons) | BLUE DEMON |
| Núcleo administrativo | `control_center/*.py`, `static/` | Preferencias, credenciales, procesos, panel HTTP, interfaz | Producto (genérico) |
| Conectores | `control_center/connectors/` | `base.py` (contrato) y un módulo por servidor MCP | Cada integración |

- La identidad no contiene datos de conectores ni de terceros; una prueba automática lo verifica.
- `connectors/azurebg.py` concentra todo lo propio de MCP-LOCAL-AZUREBG: capacidades, variables, credenciales,
  validaciones previas y perfil del túnel. Mantiene el prefijo de credenciales `MCP-LOCAL-AZUREBG` porque
  `claude_launcher.py` lo usa.
- **Agregar otro servidor MCP:** crear `connectors/<nombre>.py` con un `CONNECTOR` (ver `base.py`), registrarlo en
  `connectors/__init__.py` y elegirlo con `MCP_CC_CONNECTOR`. Hoy el panel administra un conector a la vez; el
  selector de varios conectores simultáneos queda como evolución.
- **Cambiar la marca:** editar `brand.json` y reemplazar los archivos de `assets/`. Los recursos actuales se
  generaron desde el logotipo oficial, con fondo transparente y sin la línea de contacto.

## 1. Arquitectura actual comprobada (13/12/2026)

| Pieza | Comportamiento real |
|---|---|
| `server.py` (v0.10.0) | Construye el servidor **una vez al importar** (`build_server(...)` lee `AZDO_ENABLE_*`). No hay activación en caliente: cambiar capacidades exige reiniciar el proceso. Clientes perezosos (singletons). |
| `start-mcp.ps1` | Interactivo: frase escrita por capacidad (`HABILITAR-…`), `Read-Host -AsSecureString` para `CONTROL_PLANE_API_KEY`, `AZURE_DEVOPS_PAT` y `SONAR_TOKEN`; valida con `--check-auth` por módulo; diálogo de prueba si hay escritura; ejecuta `tunnel-client run --profile azurebg-local-stdio` en primer plano; limpia variables al salir. Rechaza un segundo túnel con el mismo perfil. |
| `tunnel-client.exe` 0.0.19 | Perfil `%APPDATA%\tunnel-client\azurebg-local-stdio.yaml`: `api_key: env:CONTROL_PLANE_API_KEY` (no persiste la clave; la lee del entorno), comando `python server.py`, salud en `127.0.0.1:0` (puerto aleatorio, sin `url_file`), log a stdout. Admite por argumento `--health.url-file`, `--pid.file`, `--log.file` sin tocar el perfil. Expone `/healthz` y `/readyz`. |
| Claude | `.mcp.json` (no `mcp.json`) → `.venv\Scripts\python.exe claude_launcher.py`, capacidades en `env`. El lanzador pide el PAT en una ventana Tk. Claude Code es dueño del proceso (stdio): no se puede iniciar ni detener desde fuera sin romper la sesión. |
| Credenciales | Solo en el entorno del proceso; nada persistido. |
| Aprobación local | `LocalDialogApprover` (MessageBoxW en el escritorio interactivo) para escrituras de Boards y Wiki; operaciones en memoria (TTL 900 s). |
| Dependencias | `.venv` Python 3.13 con `mcp 2.3.0`, `pywin32 312`, `starlette`, `uvicorn` (por `mcp`), `openpyxl`, `pyodbc`. Sin Git. |

### Capacidades (verificadas en `server.py` y `start-mcp.ps1`)

| Opción | Variables | Dependencias reales |
|---|---|---|
| EnableReposMultiProject | `AZDO_REPOS_MULTI_PROJECT` | Independiente (Repos base siempre activo). |
| EnableReadFile | `AZDO_ENABLE_READ_FILE` | Independiente. |
| EnableBoards | `AZDO_ENABLE_BOARDS` | Independiente. `find_work_item_repositories` requiere además Repos multiproyecto. |
| EnableBoardsWrite | `AZDO_ENABLE_BOARDS_WRITE` + `AZDO_BOARDS_REAL_WRITES` | Independiente de Boards lectura. Requiere `boards_write_policy.json` y aprobador local (sesión interactiva). |
| EnablePipelines | `AZDO_ENABLE_PIPELINES` | Independiente. |
| EnablePullRequests | `AZDO_ENABLE_PULL_REQUESTS` | Independiente. |
| EnableSonar | `AZDO_ENABLE_SONAR` | Requiere `SONAR_TOKEN`. |
| EnableDevOpsWrite | `AZDO_ENABLE_DEVOPS_WRITE` | Solo preparación: `AZDO_DEVOPS_REAL_WRITES` nunca se define. Incluye `create_repository` (crear repositorios Git), limitada por `repository_creation` en `devops_write_policy.json`; vacía por defecto. Requiere PAT con Code (Read, write & manage). |
| EnableWiki | `AZDO_ENABLE_WIKI` | Independiente. |
| EnableWikiWrite | `AZDO_ENABLE_WIKI_WRITE` + `AZDO_WIKI_REAL_WRITES` | Independiente; registra también la lectura. Requiere aprobador local. |
| EnableSqlMetadata | `AZDO_ENABLE_SQL` | Bloqueado en la práctica (certificado TLS del servidor SQL). |

## 2. Problemas encontrados

1. `start-mcp.ps1` no se puede automatizar sin quitarle las confirmaciones. Se deja intacto; el Control Center lanza `tunnel-client.exe` directamente con el mismo contrato de variables.
2. El puerto de salud del túnel es aleatorio y no se publica: se pasa `--health.url-file` por argumento.
3. Sin Git: no hay rama; el rollback es por copias de seguridad y por archivos nuevos aislados.
4. La conexión de Claude falló en esta sesión (`Connection closed`): probablemente se canceló o expiró la ventana del PAT.
5. Reiniciar el servidor descarta operaciones de escritura pendientes de aprobación (en memoria).
6. El diálogo de aprobación necesita escritorio interactivo: la tarea programada debe ejecutarse solo con sesión iniciada.
7. Persistir el PAT cambia la postura anterior (“no almacenar”): debe validarse con Seguridad de la Información.

## 3. Diseño

```
Programador de tareas (al iniciar sesión, sin privilegios)
  → pythonw -m control_center serve --autostart   (instancia única: mutex + puerto)
      ├─ HTTP 127.0.0.1:4321 (biblioteca estándar, sin dependencias nuevas)
      ├─ Configuración  %LOCALAPPDATA%\MCP-LOCAL-AZUREBG\control-center\config.json (sin secretos, con copias)
      ├─ Credenciales   Administrador de credenciales de Windows (DPAPI, por usuario, persistencia local)
      ├─ ChatGPT: tunnel-client.exe run --profile … --health.url-file --pid.file --log.file
      │            (secretos solo en el entorno del hijo; nunca en argumentos)
      └─ Claude:  solo estado + perfil en .mcp.json; claude_launcher.py lee la credencial del almacén
```

- **Backend:** `http.server` (ThreadingHTTPServer). FastAPI no aporta nada para un único operador local.
- **Frontend:** HTML/CSS/JS sin framework, servido por el mismo proceso.
- **Seguridad del panel:** escucha solo en `127.0.0.1` (se rechaza otra dirección); cabecera `Host` validada (anti DNS rebinding); token de acceso en un archivo del perfil del usuario, intercambiado por una cookie `HttpOnly; SameSite=Strict`; token CSRF en cabecera para toda operación; `Origin` y `Sec-Fetch-Site` validados; solo JSON; CSP estricta; sin CORS.
- **Estado real:** proceso (PID vivo y creado por el panel) → disponibilidad local (`/healthz` + servidor hijo) → conectividad (`/readyz`, poll al plano de control) → Azure DevOps (`--check-auth` bajo demanda). Capacidad efectiva: llamada local a `health_check` en un servidor de prueba con la misma configuración (sin red).
- **Cambios:** pendiente → validación → copia de seguridad → confirmación (frase escrita para capacidades sensibles) → aplicar → reiniciar solo lo afectado → salud → restaurar si falla.

## 4. Archivos

Nuevos: `control_center/` (`config.py`, `vault.py`, `processes.py`, `app.py`, `__main__.py`, `static/`,
`branding/`, `connectors/`),
`scripts/install-autostart.ps1`, `scripts/uninstall-autostart.ps1`, `tests/test_control_center.py`, este documento.
Modificado: `claude_launcher.py` (lee primero el almacén de credenciales; si no hay, sigue pidiendo la ventana).

## 5. Dependencias adicionales

Ninguna. Se usa `pywin32` (ya instalado) para el Administrador de credenciales y el mutex.

## 6. Riesgos de seguridad

- Credenciales persistidas: cualquier proceso que corra como el usuario puede leerlas (propiedad de DPAPI). Mitigación: PAT con alcances mínimos y caducidad corta; validar con Seguridad.
- El panel puede habilitar escrituras: exige frase escrita y no omite políticas ni el diálogo de aprobación.
- Otros usuarios del equipo pueden alcanzar `127.0.0.1`: sin el token del perfil no pasan de la página de acceso.

## 7. Rollback

- Quitar inicio automático: `scripts\uninstall-autostart.ps1`.
- Borrar credenciales: panel o `python -m control_center credential delete <NOMBRE>`.
- Configuración: copias en `control-center\backups\`; el panel restaura la última si falla el arranque.
- Código: borrar `control_center\` y restaurar `claude_launcher.py` desde `backups\claude_launcher.py.bak`. `start-mcp.ps1`, `server.py` y las políticas no se modifican.

## 8. Comandos (PowerShell, desde la carpeta del proyecto)

```powershell
# Abrir el panel (lo inicia si no corre)
.\.venv\Scripts\python.exe -m control_center open
# Diagnóstico sin panel
.\.venv\Scripts\python.exe -m control_center status
.\.venv\Scripts\python.exe -m control_center probe chatgpt
.\.venv\Scripts\python.exe -m control_center credential list
# Guardar una credencial sin el panel (no se muestra al escribir)
.\.venv\Scripts\python.exe -m control_center credential set AZURE_DEVOPS_PAT
# Inicio automático: vista previa, registro, desactivación y desinstalación
.\scripts\install-autostart.ps1
.\scripts\install-autostart.ps1 -Register
.\scripts\uninstall-autostart.ps1 -Disable
.\scripts\uninstall-autostart.ps1
# Pruebas
.\.venv\Scripts\python.exe -m unittest tests.test_control_center
```

Estado, logs y copias: `%LOCALAPPDATA%\MCP-LOCAL-AZUREBG\control-center\`.

## 8.1 Bases de datos (Blue Demon Database Connector)

- Capa nueva **adaptadores de bases de datos**: `db_connector/` (perfiles, secretos, consultas, `adapters/sqlserver.py`,
  servicio). El adaptador SQL Server reutiliza `sql_metadata.py` sin modificarlo.
- Panel: `control_center/databases.py` y rutas `/api/databases*` (sesión, CSRF, Origin y Host como el resto). La
  contraseña solo se envía; ninguna respuesta la devuelve. La prueba de conexión corre en un proceso aparte (90 s).
- MCP: herramientas `db_*` en `server.py`, registradas solo con `BD_ENABLE_DATABASES=1`. Detalle y reglas en el README.
- Excepción TLS por perfil (`pinned` o `trust_server_certificate`), desactivada por defecto: rutas
  `POST /api/databases/tls-exception` y `DELETE /api/databases/tls-exception/<id>` (frase `EXCEPCION-TLS-<id>`),
  bitácora `tls_exceptions.jsonl`, vencimiento con reversión automática. Reglas en el README.
- Pendiente fuera del código: login dedicado (DBA), ODBC Driver 18 si se conecta por IP con
  `host_name_in_certificate`, certificado de confianza validado por Seguridad, y prueba real solo en DEV con
  autorización.

## 9. Fases

1. Componentes locales sin efectos (configuración, almacén, panel, pruebas con simulaciones). **Hecho en esta entrega.**
2. Guardar credenciales (las ingresa el usuario en el panel). Requiere aprobación.
3. Primer arranque de ChatGPT desde el panel (requiere detener el túnel manual actual). Requiere aprobación.
4. Registrar la tarea de inicio de sesión. Requiere aprobación tras revisar la vista previa.
