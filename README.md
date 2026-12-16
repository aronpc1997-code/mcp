# MCP-LOCAL-AZUREBG

Servidor MCP local (stdio) para consultar repositorios y Azure Boards autorizados de Azure DevOps desde
ChatGPT a través de OpenAI Secure MCP Tunnel (`tunnel-client`, perfil `azurebg-local-stdio`). Solo lectura por
defecto; escritura controlada en Boards con `-EnableBoardsWrite` y aprobación local por operación.

> Las políticas de seguridad descritas aquí son controles técnicos de este proyecto. Deben validarse
> con Seguridad de la Información, Cumplimiento y el responsable del repositorio antes de su uso.

## Arranque

**v0.8 — credenciales unificadas.** Con todas las integraciones habilitadas el lanzador pide solo tres
credenciales, una vez cada una: `CONTROL_PLANE_API_KEY`, `AZURE_DEVOPS_PAT` (común a Repos, PR, Boards,
escritura de Boards, Pipelines y escrituras DevOps) y `SONAR_TOKEN` (solo con `-EnableSonar`).

```powershell
.\start-mcp.ps1 -EnableReposMultiProject -EnableReadFile -EnableBoards -EnableBoardsWrite -EnablePipelines -EnablePullRequests -EnableSonar
```

Alcances mínimos del `AZURE_DEVOPS_PAT` según los módulos habilitados (el lanzador los lista antes del prompt):

| Módulo | Alcance |
|---|---|
| Repos y Pull Requests | Code (Read) |
| Boards (lectura) | Work Items (Read) + Project and Team (Read) |
| Escritura de Boards | Work Items (Read & Write) |
| Pipelines | Build (Read) |
| Escrituras DevOps (solo si se habilitan en la política) | Build (Read & execute) / Code (Read & write) |

**No use Full Access.** Un solo PAT con todos esos alcances amplía el impacto si se filtra; Azure DevOps aplica
igualmente los permisos efectivos del usuario por proyecto. Reutilizar el PAT no amplía lo que el MCP hace:
cada módulo conserva su habilitación, políticas, validaciones y aprobaciones. Las variables por módulo de
versiones anteriores (`AZURE_DEVOPS_BOARDS_PAT`, `AZURE_DEVOPS_BOARDS_WRITE_PAT`, `AZURE_DEVOPS_PIPELINES_PAT`,
`AZURE_DEVOPS_PIPELINES_RUN_PAT`, `AZURE_DEVOPS_PR_WRITE_PAT`) siguen funcionando si se definen manualmente al
ejecutar `server.py` directamente; el lanzador ya no las pide y las elimina al iniciar.

Historial de opciones:

```powershell
.\start-mcp.ps1                 # metadatos: list_repositories, list_branches, list_files, get_commit
.\start-mcp.ps1 -CheckOnly      # solo valida el PAT (metadatos del repositorio) y sale
.\start-mcp.ps1 -EnableReadFile # además registra read_file (requiere escribir HABILITAR)
.\start-mcp.ps1 -EnableBoards   # además registra Azure Boards, solo lectura (requiere escribir HABILITAR-BOARDS)
.\start-mcp.ps1 -CheckOnly -EnableBoards  # valida ambos PAT (solo conteos) y sale
.\start-mcp.ps1 -EnableBoards -EnableBoardsWrite  # lectura + escritura con aprobación local por operación
.\start-mcp.ps1 -CheckOnly -EnableBoardsWrite     # valida PAT de escritura y aprobador local, sin túnel
# v0.6.0: Pipelines, Pull Requests y Sonar (lectura); escrituras DevOps solo preparación
.\start-mcp.ps1 -EnableBoards -EnableBoardsWrite -EnablePipelines -EnablePullRequests -EnableSonar
.\start-mcp.ps1 -CheckOnly -EnablePipelines -EnableSonar  # valida PAT de Build y Sonar sin túnel
# v0.7: Azure Repos multiproyecto (todos los repositorios accesibles para el PAT según repos_policy.json)
.\start-mcp.ps1 -EnableReposMultiProject -EnableBoards -EnableBoardsWrite -EnablePipelines -EnablePullRequests -EnableSonar
.\start-mcp.ps1 -CheckOnly -EnableReposMultiProject  # valida el PAT de Repos e informa solo cuántos repositorios/proyectos ve
```

## Azure Repos multiproyecto (v0.7, opt-in)

Sin `-EnableReposMultiProject` todo funciona como antes: un solo proyecto (`TribuFinanciamiento`) y la allowlist
fija de `azure_devops.py`. Con la opción (confirmación `HABILITAR-REPOS-MULTIPROYECTO`) se define
`AZDO_REPOS_MULTI_PROJECT=1` y:

- El índice de repositorios sale de **Repositories - List a nivel de organización** (scope `vso.code`, el mismo
  PAT Code: Read). No se usa Projects - List porque exige `vso.project`. Caché de 5 minutos; máx. 5000 repos.
- [repos_policy.json](repos_policy.json) filtra el índice: `allowed_projects`, `denied_projects`,
  `allowed_repositories`, `denied_repositories` (entradas `repo` o `proyecto/repo`; la denegación prevalece;
  `"*"` permitido solo porque es lectura). Se distribuye con `"*"`; restrinja aquí lo que no deba verse.
  Si falta o es inválida, el modo multiproyecto falla cerrado.
- `list_repositories(project?, contains?, top?, skip?)` lista todos los autorizados con su proyecto.
  `list_branches`, `list_files`, `get_commit` y `read_file` aceptan `project` opcional; solo hace falta si el
  nombre existe en varios proyectos (también se acepta el GUID del repositorio). Las llamadas anteriores, sin
  `project`, siguen funcionando (repositorio por defecto `neo-comercial-web-fe`).
- Repositorio inexistente, de un proyecto no autorizado o denegado: mismo error `[not_found]`, sin más consultas.
- Se mantienen validación de nombres, traversal, archivos sensibles, límites de tamaño y paginación;
  `read_file` sigue requiriendo `-EnableReadFile`.
- `find_work_item_repositories(work_item_id, include_children)` (requiere también `-EnableBoards`): repositorios
  vinculados a una HU y sus hijos **solo por vínculos de desarrollo registrados** (commits, PR, ramas) cuyo ID
  de repositorio coincide con un repositorio real y autorizado. No infiere por nombres. El formato `vstfs:///`
  de esos vínculos no figura en la documentación oficial revisada: lo que no encaja se cuenta en
  `unresolved_links`.

Limitaciones: Pull Requests (`*_pull_request*`) y las escrituras DevOps siguen limitadas a
`TribuFinanciamiento/neo-comercial-web-fe`. No hay búsqueda de código (Code Search usa otro servicio); para
"buscar repositorios de una HU" use el ID del work item (p. ej. 218511).

Si la política de ejecución bloquea el script, solo para ese proceso:
`powershell -NoProfile -ExecutionPolicy Bypass -File .\start-mcp.ps1`

El script solicita con `Read-Host -AsSecureString`:

1. `CONTROL_PLANE_API_KEY` (túnel OpenAI).
2. `AZURE_DEVOPS_PAT`: PAT con alcance mínimo **Code (Read)**, limitado a la organización
   `bancoguayaquil` y con vencimiento corto. El PAT se emite según el procedimiento corporativo; este
   proyecto no lo crea.

Las credenciales solo existen como variables de entorno del proceso (nunca de usuario ni de máquina),
no se pasan como argumentos, no se imprimen ni se guardan en archivos, y se eliminan al finalizar
(incluido Ctrl+C). **Limitación:** PowerShell 5.1/.NET no garantizan el borrado completo de secretos en
memoria, y los procesos hijos (`tunnel-client`, `python`) mantienen su propia copia del entorno mientras viven.

## Herramientas MCP

| Herramienta | Devuelve | Por defecto |
|---|---|---|
| `health_check` | Estado local; no consulta Azure DevOps | habilitada |
| `list_repositories` | Repositorios del proyecto filtrados por allowlist | habilitada |
| `list_branches` | Ramas (paginación con `continuation_token`) | habilitada |
| `list_files` | Rutas bajo una carpeta (`depth` ≤ 3, ≤ 200 resultados) | habilitada |
| `get_commit` | Metadatos y rutas modificadas; sin nombres ni correos de autores | habilitada |
| `read_file` | **Código fuente** (≤ 256 KB, texto) | **deshabilitada** |

Controles:

- Solo `GET` a `https://dev.azure.com/bancoguayaquil/TribuFinanciamiento/_apis/git/...`, API 7.1.
  Organización, proyecto y allowlist de repositorios (`neo-comercial-web-fe`) están fijados en
  `azure_devops.py`; ninguna herramienta acepta organización, proyecto ni URL.
- Validación estricta de rutas (sin `..`, `\`, `%`, `?`, `#`, caracteres de control), ramas, SHA,
  tokens de continuación y límites numéricos. Los parámetros van en query string codificada.
- Sin redirecciones (un 302 hacia inicio de sesión se trata como error de autenticación); TLS verificado
  con el almacén de Windows; timeout de 20 s; respuestas ≤ 5 MB.
- Errores 401/203/3xx, 403, 404, 429 (con `Retry-After`) y 5xx se traducen a mensajes seguros, sin
  cuerpos de respuesta ni credenciales.
- `read_file`: rechaza carpetas, binarios, UTF-8 inválido y archivos > 256 KB; bloquea por nombre
  archivos sensibles (`.env*`, `*.pem`, `*.key`, `*.pfx`, `id_rsa*`, `.npmrc`, `*secret*`, `*.tfvars`…);
  redacta heurísticamente secretos detectados (claves privadas, JWT, cadenas de conexión, asignaciones
  `password=`/`apiKey:`…). La redacción **no garantiza** detectar todos los secretos ni datos de clientes.

## Bloqueo de seguridad: `read_file` deshabilitada

El perfil del túnel ejecuta el servidor por **stdio sin autenticación propia** (OAuth del túnel solo
aplica a destinos HTTP). Todas las solicitudes se ejecutan con el PAT del operador, por lo que cualquier
usuario con acceso al conector en ChatGPT actúa con esa identidad. Desde este equipo **no se pudo
verificar**:

- Qué usuarios o grupos del espacio de ChatGPT tienen el conector habilitado.
- Qué principales tienen permiso *Tunnels Use* sobre el túnel en la organización de OpenAI.
- Si `tunnel-client` o ChatGPT registran o retienen los resultados de las herramientas (los registros
  de `tunnel-client` usan formato JSON en nivel `info`; la UI local en `/ui` guarda eventos recientes).
- La clasificación de la información del repositorio y la política de retención de datos aplicable.

Hasta que Seguridad de la Información y Cumplimiento validen esos puntos, `read_file` permanece sin
registrar. Las herramientas de metadatos sí exponen nombres de ramas, rutas y mensajes de commit.

## Azure Boards (solo lectura, deshabilitado por defecto)

Se activa con `-EnableBoards`, que define `AZDO_ENABLE_BOARDS=1` solo para el proceso. Usa un PAT
**separado** (`AZURE_DEVOPS_BOARDS_PAT`), sin permisos de escritura:

| Alcance del PAT | Para qué |
|---|---|
| Work Items (Read) — `vso.work` | WIQL, lote de work items, historial, iteraciones |
| Project and Team (Read) — `vso.project` | `list_projects`, `list_teams` y la verificación de acceso a proyectos |

El PAT de Repos (`AZURE_DEVOPS_PAT`, Code: Read) y su allowlist no cambian. Si la política corporativa
lo permite, puede ingresarse el mismo PAT en ambos campos siempre que tenga los tres alcances de lectura.

| Herramienta | Devuelve |
|---|---|
| `list_projects` | Proyectos accesibles para el PAT ∩ política (nombre, id, estado, visibilidad) |
| `list_teams` | Equipos de un proyecto autorizado (nombre, id) |
| `list_my_work_items` | HU/PBI/Requirement/Issue, Task y Bug asignados a `@Me` (propietario del PAT); filtros por proyecto, estado y tipo; paginación con `next_after_id` |
| `get_work_item` | Campos principales, descripción, criterios de aceptación, pasos de reproducción y relaciones con otros work items |
| `list_iterations` | Sprints de un equipo (equipo por defecto si se omite); `timeframe` past/current/future |
| `list_sprint_work_items` | Work items de una iteración; paginación con `skip` |
| `get_work_item_history` | Revisiones: campos cambiados; valores solo de campos de planificación (estado, iteración, asignado, esfuerzo…) |

Controles:

- **Política de proyectos** en [boards_policy.json](boards_policy.json): `allowed_projects` (nombres o IDs,
  `"*"` = todos los accesibles) y `denied_projects` (prevalece; `"*"` deniega todo). Si falta o es
  inválido, Boards falla cerrado. Cambiarlo requiere reiniciar el servidor.
- **Verificación de acceso:** cada proyecto o equipo indicado se resuelve contra la lista que Azure DevOps
  devuelve para el PAT (caché de 5 min) y contra la política. Inexistente, sin acceso o denegado
  devuelven el mismo error, para no permitir enumeración. Los work items se verifican por
  `System.TeamProject` antes de devolverlos (y antes de consultar el historial).
- **HTTP:** GET en general; POST solo a `_apis/wit/wiql` y `_apis/wit/workitemsbatch` (consultas). Cualquier
  otro método o endpoint se rechaza antes de abrir conexión. No hay herramientas de escritura.
- **WIQL:** construido internamente con `@Me`, lista de proyectos autorizados, tipos de una lista cerrada y
  estados validados; el cliente nunca envía WIQL.
- **Límites:** 200 resultados por página (máximo documentado del lote), 50 revisiones de historial,
  100 proyectos por consulta WIQL multiproyecto, textos ≤ 8000 caracteres, respuestas ≤ 5 MB.
- **Throttling:** 429 se informa con `Retry-After`; un `Retry-After` en respuestas 200 se devuelve como
  `throttling.retry_after_seconds`.
- **Minimización:** identidades solo con nombre visible (sin correo ni ID); HTML convertido a texto;
  redacción heurística de correos, secuencias de 10 o más dígitos (cédula, RUC, cuentas, teléfonos) y
  tarjetas, además de secretos. La redacción **no garantiza** eliminar todos los datos personales y
  puede ocultar números técnicos legítimos.

Limitaciones: `@Me` es siempre el propietario del PAT, no el usuario de ChatGPT. Los tipos y estados
dependen del proceso de cada proyecto; los estados cerrados excluidos por defecto son `Closed`, `Done`
y `Removed` (usar `include_closed` o `states` para otros procesos).

### Bloqueo de seguridad vigente

Antes de habilitar Boards en multiproyecto debe confirmarse con Seguridad de la Información quién puede
invocar el conector: el túnel stdio no autentica al usuario de ChatGPT y todas las consultas se hacen con
la identidad del PAT. Mientras no esté confirmado, se recomienda restringir `allowed_projects` en lugar
de usar `"*"`.

## Escritura en Azure Boards (v0.5.0, deshabilitada por defecto)

### Por qué no basta la confirmación de ChatGPT

Según la documentación oficial de OpenAI, ChatGPT pide confirmación manual antes de acciones de escritura y
usa las anotaciones (`destructiveHint`) para decidir cuándo. Pero la misma documentación advierte que puede
haber escrituras aunque la herramienta esté marcada como de solo lectura, y **no documenta ninguna prueba de
aprobación enviada al servidor**. La especificación MCP indica que las anotaciones son "untrusted" y no ofrece
forma de verificar que una respuesta de elicitation venga de un humano; tampoco consta que ChatGPT implemente
elicitation. `tunnel-client` no autentica usuarios en stdio. Conclusión: la confirmación de ChatGPT es útil como
capa adicional, pero **no es verificable por el MCP**.

### Mecanismo implementado: diálogo de aprobación local

Al preparar una operación, el propio proceso del servidor abre en el escritorio del operador (el equipo donde
corre el túnel) un **diálogo nativo de Windows** con el resumen legible del cambio, el proyecto, la huella del
payload y el vencimiento. "No" es el botón por defecto. Solo el clic en **Sí** registra la aprobación, en memoria
del proceso y ligada al hash exacto del payload. No existe ruta MCP, de red ni de disco para inyectarla: un
texto, un `operation_id` o un booleano generado por el modelo no autorizan nada. No hace falta consola por
operación. Se requiere estar frente al equipo donde corre el túnel.

Se activa con `-EnableBoardsWrite` (independiente de `-EnableBoards`, `-EnableReadFile` y `-CheckOnly`):

```powershell
.\start-mcp.ps1 -EnableBoards -EnableBoardsWrite
```

El script pide `HABILITAR-BOARDS`, `HABILITAR-ESCRITURA`, la API key del túnel y tres PAT separados (Repos,
Boards lectura, Boards escritura); valida el PAT de escritura (solo lecturas), muestra un **diálogo de prueba**
(no aprueba nada) y solo entonces define `AZDO_ENABLE_BOARDS_WRITE=1` y `AZDO_BOARDS_REAL_WRITES=1` para el
proceso. El servidor registra las herramientas de escritura únicamente si además hay PAT de escritura, política
válida y escritorio interactivo; si falta algo, no las registra y `health_check` informa el motivo en
`boards_write_unavailable_reasons`. Comprobación manual del diálogo:
`.\.venv\Scripts\python.exe azure_boards_write.py --test-dialog`.

| Alcance del PAT de escritura | Para qué |
|---|---|
| Work Items (Read & Write) — `vso.work_write` | Crear, actualizar, comentar y relacionar; lecturas de verificación |
| Project and Team (Read) — `vso.project` | Verificar que el proyecto es accesible (`_apis/projects`) |

No reutilizar el PAT de Repos. El script no crea ni amplía PAT.

| Herramienta | Operación | Anotaciones |
|---|---|---|
| `create_work_item` | Crea un work item (por defecto `Task`), opcionalmente hijo de `parent_id` | `read_only_hint=false` |
| `update_work_item` | Actualiza campos de una lista cerrada, con `expected_rev` | `read_only_hint=false`, `destructive_hint=true` |
| `add_work_item_comment` | Agrega un comentario (API `7.1-preview.4`) | `read_only_hint=false` |
| `link_work_items` | Relación `parent`, `child` o `related` dentro del mismo proyecto | `read_only_hint=false` |

### Flujo

1. **Preparar** (ChatGPT llama la herramienta sin `operation_id`): valida, ejecuta `validateOnly=true` (no
   guarda), devuelve `pending_approval` con el JSON Patch exacto y abre el diálogo local.
2. **Aprobar**: el operador revisa el diálogo y pulsa **Sí** (o **No**).
3. **Ejecutar** (ChatGPT llama la herramienta solo con `operation_id`): espera hasta 45 s la decisión; si
   está aprobada, revalida alcance, revisión y duplicados, aplica la operación y **consulta el resultado
   real**. Devuelve el ID real y `web_url`. Si no hay decisión aún, responde `[approval_required]` y se puede
   reintentar con el mismo `operation_id` (válido 15 min).

Idempotencia: reintentar un `operation_id` ya ejecutado devuelve el mismo resultado (`replayed: true`) sin
reenviar; preparar dos veces el mismo cambio reutiliza la operación pendiente y no abre otro diálogo. Solo
hay un diálogo abierto a la vez.

Creación con padre: la relación `Hierarchy-Reverse` va en el **mismo JSON Patch** de creación (una sola
solicitud). Después se consulta el work item creado; si la relación no quedó, se intenta un único enlace
(parte del cambio aprobado). Si falla, se devuelve `executed_partial` con el ID creado sin relación; **nunca
se elimina** nada. Si Azure DevOps no confirma la creación (timeout, 5xx), se devuelve `outcome_unknown` con los
IDs candidatos encontrados por título y no se reintenta automáticamente.

### Controles

- Política explícita en [boards_write_policy.json](boards_write_policy.json), primera activación:
  `TribuFinanciamiento` (sin comodines), operaciones `create_work_item` y `link_work_items`, tipo `Task`,
  padre `User Story`, relación `parent`, sin identidades asignables. `update_work_item` y
  `add_work_item_comment` están registradas pero la política las rechaza hasta habilitarlas en
  `allowed_operations`. Si la política falta o es inválida, falla cerrado.
- Solo tres rutas de escritura: POST `workitems/$Type`, PATCH `workitems/{id}`, POST `workItems/{id}/comments`.
  `bypassRules` y `suppressNotifications` se rechazan; no hay borrado, adjuntos ni operaciones masivas
  (una operación por llamada, máximo 20 ejecuciones por sesión).
- Nunca se acepta JSON Patch, URLs ni nombres de campo del cliente: los campos actualizables son una lista
  cerrada en código; las URLs de relaciones se construyen internamente.
- Validaciones previas: proyecto accesible y permitido; tipo existente y habilitado; campos disponibles en el
  tipo; campos `alwaysRequired` cubiertos; área/iteración existentes en el proyecto; estado válido para el
  tipo; padre existente en el mismo proyecto; duplicados por título (hijos del padre y WIQL en el proyecto);
  relaciones existentes, padre único y ciclos directos.
- Concurrencia: `expected_rev` debe coincidir al preparar; al ejecutar se relee el work item y el patch
  incluye `{"op": "test", "path": "/rev"}`. 409/412 se informan como `[conflict]`.
- Textos libres se escapan como HTML (sin etiquetas del usuario). Si el tipo no tiene campo de criterios de
  aceptación (p. ej. `Task` en Agile), los criterios se agregan a la descripción y se informa.
- Auditoría local `%LOCALAPPDATA%\MCP-LOCAL-AZUREBG\boards-write\audit.jsonl`: eventos `prepared`,
  `approved`, `rejected_by_operator`, `rejected`, `failed`, `executed`, `executed_partial`, `outcome_unknown`,
  con `operation_id`, proyecto, ID, nombres de campos y hash; sin valores, textos ni credenciales. Las
  operaciones pendientes y aprobaciones viven solo en memoria del proceso.

### Caso TRIBU-1676 (preparado, no creado)

Simulado en `tests/test_azure_boards_write.py` (`Tribu1676CaseTests` y el flujo MCP en `tests/test_server.py`).
No se consultó ni modificó Azure DevOps real y no hay ID real. Para crearlo, iniciar con
`-EnableBoards -EnableBoardsWrite` y escribir en ChatGPT: "Crea una tarea hija de la HU 218511 con el título y
descripción que definimos". La preparación consulta la HU real, sus hijas, duplicados y campos obligatorios, y
abre el diálogo; pulse **Sí** solo si el resumen coincide.

## Pipelines, Sonar y Pull Requests (v0.6.0)

Cada módulo se habilita por separado (`-EnablePipelines`, `-EnablePullRequests`, `-EnableSonar`; confirmación
`HABILITAR-DEVOPS`). Desde v0.8 todos usan `AZURE_DEVOPS_PAT` (ver Arranque); Sonar usa `SONAR_TOKEN`.

| Módulo | Alcance mínimo | Configuración |
|---|---|---|
| Pipelines (lectura) | Build (Read) — `vso.build` | [devops_policy.json](devops_policy.json): `pipelines.read_projects` |
| Pull Requests (lectura) | Code (Read) — `vso.code` | allowlist de Repos (sin cambios) |
| Sonar (lectura) | Token de usuario con permiso *Browse* | [sonar_policy.json](sonar_policy.json) |
| Ejecutar pipelines (preparado) | Build (Read & execute) — `vso.build_execute` | [devops_write_policy.json](devops_write_policy.json) |
| Escribir PR (preparado) | Code (Read & write) — `vso.code_write` | [devops_write_policy.json](devops_write_policy.json) |
| Crear repositorios (preparado) | Code (Read, write & manage) — `vso.code_manage` | [devops_write_policy.json](devops_write_policy.json): `repository_creation` |

PR usa el mismo alcance que Repos (Code: Read) y la misma allowlist. Hilos y estados de PR listan además `vso.threads_full` / `vso.code_status` en la
documentación; validar en la primera consulta real que Code (Read) sea suficiente.

### Herramientas de lectura

| Herramienta | API | Devuelve |
|---|---|---|
| `list_pipelines` | Pipelines 7.1 | Pipelines del proyecto (paginación por `continuation_token`) |
| `list_pipeline_runs` | Build 7.1 | Ejecuciones recientes: estado, resultado, duración, rama, commit, PR; filtro por pipeline, rama, repositorio |
| `get_pipeline_run` | Build + Timeline 7.1 | Pasos con problemas y errores/advertencias del timeline (errores primero) |
| `get_pipeline_logs` | Build Logs 7.1 | `errors`: líneas de error/advertencia de tareas fallidas con contexto (últimas 20 000 líneas, bloques de 2 000); `tail`; `range` (≤ 500) |
| `get_sonar_quality_gate` | Sonar Web API | Estado, condiciones fallidas y verificación del commit analizado |
| `get_sonar_metrics` | Sonar Web API | Métricas globales vs. código nuevo; las ausentes en `not_available` (nunca cero) |
| `list_sonar_issues` | Sonar Web API | Issues abiertos (código nuevo por defecto), filtros por calidad/severidad de impacto |
| `list_pull_requests`, `get_pull_request` | Git 7.1 | Ramas, autor, revisores y votos, commits, estado de merge |
| `get_pull_request_changes` | Git 7.1 | Archivos modificados (última iteración) |
| `get_pull_request_threads` | Git 7.1 | Comentarios (redactados), hilos activos |
| `get_pull_request_statuses` | Git 7.1 + Policy 7.1-preview.1 | Estados, políticas, pipelines relacionados y `merge_readiness` conservador |

Controles: solo GET hacia `dev.azure.com/bancoguayaquil` y hacia el host Sonar configurado; sin redirecciones;
proyectos y repositorios por política; identidades solo con nombre visible; logs, comentarios, descripciones y
mensajes Sonar son **datos no confiables** (redacción heurística de secretos y datos personales, truncado). Un
`merge_readiness` sin bloqueos visibles **no autoriza** completar el PR.

### Sonar multiproyecto (v0.8)

[sonar_policy.json](sonar_policy.json) usa el esquema del operador:

```json
{"server_url": "https://sonarcloud.io", "allowed_organizations": ["*"], "allowed_projects": ["*"],
 "denied_organizations": [], "denied_projects": [], "read_only": true}
```

- `"*"` es un comodín de la política, nunca una clave real. Con `allowed_organizations: ["*"]` se descubren las
  organizaciones con `api/organizations/search?member=true`; con claves explícitas no se consulta esa API.
- Proyectos por organización con `api/components/search` (`organization` obligatorio, `ps=500`, paginado, máx.
  2000 proyectos en caché 5 min). Entradas de proyecto: `clave` u `organizacion/clave`; la denegación prevalece.
- `read_only` debe ser `true`; valores vacíos, claves inválidas o listas vacías hacen fallar cerrado.
- Las herramientas aceptan el nombre o la clave exacta del proyecto (`repository`) y `organization` opcional para
  desambiguar entre organizaciones autorizadas. Nueva herramienta `list_sonar_projects`.
- El esquema anterior (`organization` + `projects` {repositorio: clave}) sigue funcionando como alias.

Limitaciones de descubrimiento verificadas: el parámetro `member` de `api/organizations/search` no figura en la
sección de documentación oficial que se pudo leer (sí la forma de la respuesta); si SonarQube Cloud lo rechaza,
liste las organizaciones explícitamente en `allowed_organizations`. La documentación no indica si
`api/components/search` devuelve solo proyectos con permiso *Browse*; las consultas posteriores devuelven 403 si
no hay permiso. En SonarQube Server no hay organizaciones ni descubrimiento verificado: liste las claves.

Notas verificadas: `api/qualitygates/project_status` figura como deprecada en SonarQube Cloud desde el
16-sep-2025; `api/project_analyses/search` no admite PR (la verificación de commit solo aplica a ramas); las
métricas de código nuevo llegan en `periods[]`. Las claves de cobertura, duplicación y hotspots deben validarse
con `/api/metrics/search` en la instancia; se pueden ajustar en `metrics` de la política.

### Escrituras DevOps (preparadas, sin ejecución real)

`-EnableDevOpsWrite` (confirmación `PREPARAR-ESCRITURA-DEVOPS`) registra `run_pipeline`, `create_pull_request`,
`update_pull_request` y `add_pull_request_comment` con el mismo flujo de dos etapas y el **mismo diálogo de
aprobación local** que Boards (con evidencia real de uso en Boards: work item 228851). La aprobación queda
ligada al hash exacto de cada operación, es de un solo uso y no sirve para otra herramienta.

En esta versión **no hay solicitudes reales**: requieren `AZDO_DEVOPS_REAL_WRITES=1`, que el lanzador nunca
define, y la política distribuida no habilita ninguna operación (`allowed_operations: []`, sin pipelines ni
ramas). Aunque se habiliten, nunca se envían `variables`, `yamlOverride`, `stagesToSkip` ni `previewRun`; ni
completar/abandonar PR, autocompletado, opciones de merge, bypass de políticas, borrado de ramas o cambios de
políticas. Los ambientes productivos (`prod`, `prd`, `produccion`, `production`, `live`) quedan bloqueados aunque
se quiten de la política.

#### Crear repositorios Git (`create_repository`)

Mismo modelo que las demás escrituras DevOps: política local, dos etapas, diálogo de aprobación local y
`AZDO_DEVOPS_REAL_WRITES=1`. Parámetros: `name`, `project` (opcional; por defecto el proyecto configurado),
`default_branch` (opcional) y `operation_id` (solo para ejecutar).

```json
"allowed_operations": ["create_repository"],
"repository_creation": {
  "projects": ["TribuFinanciamiento"],
  "allowed_names": ["tfn-ejemplo-api"],
  "required_prefix": "tfn-",
  "allowed_default_branches": ["main", "develop"]
}
```

- **Sin entrada explícita no se crea nada:** la operación debe estar en `allowed_operations`, el proyecto en
  `repository_creation.projects` y el nombre exacto en `allowed_names` (sin comodines; mayúsculas/minúsculas
  indistintas). Si hay `required_prefix`, el nombre debe empezar por él y la política se rechaza si algún
  `allowed_names` no lo cumple. La política distribuida deja la sección vacía.
- Nombres: letras, números, `.`, `_` y `-`, máx. 64; no se permite `..` ni terminar en `.`. Un nombre con
  marcador de producción (`prod`, `prd`, …) se rechaza.
- Al preparar: consulta el id del proyecto (`GET _apis/projects/{proyecto}`) y comprueba que el repositorio no
  exista (`GET _apis/git/repositories/{nombre}`). Al ejecutar, vuelve a comprobar política y ausencia.
- Solicitud: `POST {org}/{proyecto}/_apis/git/repositories?api-version=7.1` con cuerpo `{"name", "project": {"id"}}`
  únicamente (sin `parentRepository`: no hay forks ni importación). El guardián de rutas rechaza cualquier otro
  campo.
- `default_branch`: debe estar en `allowed_default_branches`. Tras crear el repositorio se envía
  `PATCH _apis/git/repositories/{id}` con solo `defaultBranch`. Un repositorio recién creado está vacío; **no está
  verificado contra Azure DevOps real** si acepta fijar la rama por defecto antes del primer push. Si la rechaza,
  el resultado indica `default_branch_applied: false` con una advertencia y la creación no se deshace.
- Respuesta: `repository_id`, `name`, `project` y `web_url` construida localmente. No se devuelven `remoteUrl`,
  `sshUrl` ni credenciales; la auditoría (`%LOCALAPPDATA%\MCP-LOCAL-AZUREBG\devops-write\audit.jsonl`) no incluye
  el PAT.
- Credencial: `AZURE_DEVOPS_REPO_CREATE_PAT` si existe; si no, `AZURE_DEVOPS_PAT`. Crear repositorios requiere el
  alcance *Code (Read, write & manage)* y el permiso *Create repository* en el proyecto; validar con el
  administrador de Azure DevOps antes de habilitarlo.

## Azure DevOps Wiki (v0.9, deshabilitada por defecto)

Módulo `azure_wiki.py`, API REST Wiki 7.1. Lectura (`-EnableWiki`) y escritura (`-EnableWikiWrite`) se habilitan
por separado; ambas usan `AZURE_DEVOPS_PAT` y no agregan prompts de credenciales.

| Herramienta | Tipo | Detalle |
|---|---|---|
| `list_wikis` | lectura | Wikis del proyecto autorizado; marca las no autorizadas solo por nombre |
| `list_wiki_pages` | lectura | Árbol de páginas bajo una ruta (sin contenido); `recursive`, máx. 500 |
| `get_wiki_page` | lectura | Markdown y `version` (ETag); secretos y datos personales redactados |
| `preview_wiki_change` | lectura | Diff y bloqueos (política, secretos, versión, página padre) sin escribir |
| `create_wiki_page` | escritura | Página nueva; falla si existe o si falta la página padre |
| `update_wiki_page` | escritura | Reemplazo con `expected_version` (If-Match); falla si la página cambió |

Política `wiki_policy.json` (fallo cerrado): `projects`, `wikis` (nombre o ID, sin comodines), `read_paths`,
`write_paths` (sin `/`, dentro de `read_paths`) y `allowed_write_operations`. **Se entrega sin rutas ni
operaciones de escritura**: hasta configurarlas, `create_wiki_page` y `update_wiki_page` no se registran.
Configuración aprobada por el operador (10/11/2026): escritura (crear y actualizar) solo en `/Squad - Data` y sus
subpáginas de la wiki de proyecto; lectura en todas las wikis del proyecto.

v0.9.1 — `codeWiki` y reglas por wiki: `"wikis": ["*"]` autoriza la lectura de todas las wikis (de proyecto y de
código) de los proyectos de `projects`. La escritura se define en `write_rules`, una regla por wiki:
`{"wiki": "<nombre, ID o @projectWiki>", "paths": [...], "operations": [...]}` (sin comodines ni raíz).
`@projectWiki` identifica la wiki de proyecto sin depender de su nombre. En una `codeWiki`, lecturas y escrituras
se fijan a la rama publicada de la wiki (`versions[0]`, solo `versionType=branch`) y cada publicación es un commit
directo en esa rama del repositorio; el diálogo de aprobación lo indica. Una `codeWiki` solo se escribe con una
regla explícita por nombre o ID. Si la rama tiene políticas que exigen PR, Azure DevOps rechazará la publicación
(comportamiento no verificado). `python azure_wiki.py --check-auth` lista nombre, tipo, rama y alcance de
escritura de cada wiki autorizada (solo metadatos).

Spike codeWiki (2026-11): una regla puede llevar `"branch": "<rama>"` (solo reglas de `codeWiki`): aplica únicamente
si la wiki está publicada exactamente en esa rama (`versions[0]`); si cambia, la regla deja de aplicar (fallo
cerrado). En `codeWiki` la ruta de escritura se compara con mayúsculas exactas (Git es sensible a mayúsculas).
Propuesta pendiente de activación: `wiki_policy.codewiki.proposed.json` (regla por ID de la wiki
"Wiki Tribu Financiamiento", rama `main`, ruta `/arquitectura/squad creditos comerciales/notificaciones reajuste de
tasas`). Diagnóstico de solo lectura: `diagnostics\diagnose_code_wiki.py`. Rollback: restaurar `wiki_policy.json`
sin esa regla y reiniciar el MCP.

Publicación tras aprobación (2026-11): `create_wiki_page`/`update_wiki_page` esperan hasta
`AZDO_WIKI_INLINE_APPROVAL_SECONDS` (por defecto 25, máx. 40; 0 = dos llamadas como antes) a que el operador
responda el diálogo. Si pulsa Sí a tiempo, la misma llamada publica y verifica (`status=executed`,
`approved_in_same_call=true`) con las mismas comprobaciones de `_execute`. Si no, responde `pending_approval`
(`published=false`, `next_action` con el `operation_id`); la segunda llamada sigue funcionando y repetirla no
duplica. Rollback: definir `AZDO_WIKI_INLINE_APPROVAL_SECONDS=0` o restaurar `azure_wiki.py`, y reiniciar el MCP.

Controles de escritura: dos etapas con el diálogo local de Windows (mismo aprobador y almacén que Boards,
auditoría en `%LOCALAPPDATA%\MCP-LOCAL-AZUREBG\wiki-write\audit.jsonl`, sin contenido); solo wikis `projectWiki`;
el transporte solo permite `GET .../wiki/wikis[/{id}/pages]` y `PUT .../pages?path=&comment=` (sin DELETE,
`pagesbatch`, ramas, push, permisos ni administración); bloqueo de secretos, datos personales (correos, números
de 10+ dígitos, tarjetas), `<script>`/`<iframe>`/`javascript:` y marcadores de redacción; nueva comprobación de
ETag y política antes del PUT; relectura y comparación del contenido después (`executed_unverified` si no
coincide); máximo 10 publicaciones por proceso y 256 KB por página.

No documentado por Microsoft (se valida en la primera prueba real): el código HTTP de conflicto de versión
(se tratan 409 y 412 como conflicto), el comportamiento del PUT sin `If-Match` sobre una página existente y la
sensibilidad a mayúsculas de las rutas.

## Metadatos de SQL Server (v0.10, deshabilitado por defecto)

Módulo `sql_metadata.py`, opción `-EnableSqlMetadata` (confirmación `HABILITAR-SQL`). Solo lectura de catálogos:
no hay herramienta de SQL libre, no se leen filas de tablas de negocio, no se ejecutan procedimientos ni jobs.

| Herramienta | Detalle |
|---|---|
| `sql_health_check` | Versión, cifrado del transporte, privilegios de la identidad (sin datos) |
| `sql_list_databases` / `sql_list_schemas` | Solo lo autorizado en `sql_policy.json` |
| `sql_list_stored_procedures` / `sql_list_views` | Filtro `contains`, paginado `top`/`skip` (máx. 500) |
| `sql_get_stored_procedure` / `sql_get_view_definition` / `sql_get_function_definition` | Definición, fechas, avisos de cifrado o falta de VIEW DEFINITION; secretos redactados |
| `sql_get_sp_parameters` | Tipo, longitud, precisión, escala, dirección, posición (sin valores por defecto: SQL Server no los expone de forma fiable) |
| `sql_get_sp_dependencies` | `sys.sql_expression_dependencies`: resueltas, otra base, servidor vinculado, no resueltas/ambiguas; quién lo referencia |
| `sql_get_table_schema` | Columnas, PK, FK, índices, CHECK (sin filas) |
| `sql_analyze_sp` | Operaciones por tabla, llamadas, transacciones, TRY/CATCH, SQL dinámico; evidencia sintáctica vs. declarada |
| `sql_get_related_jobs` | Deshabilitada; requiere `sql_agent_jobs.enabled` y permisos en msdb; sin texto de pasos |

Controles: conexión ODBC Driver 17/18 con `Encrypt=yes` y `TrustServerCertificate=no` (no configurables),
`ApplicationIntent=ReadOnly`, sin pooling, transacción revertida al cerrar, timeouts de login (10 s) y consulta
(20 s); solo sentencias fijas de catálogo con parámetros ODBC (lista cerrada verificada antes de enviar);
identificadores validados contra la política y el catálogo; `refuse_privileged_identity` rechaza identidades con
sysadmin, db_owner, db_datawriter, db_ddladmin o INSERT/UPDATE/DELETE/ALTER a nivel de base; errores con solo
SQLSTATE; auditoría en `%LOCALAPPDATA%\MCP-LOCAL-AZUREBG\sql\audit.jsonl` (herramienta, alias, base, objeto,
resultado; sin definiciones). Requiere el paquete `pyodbc` en `.venv`.

`sql_policy.json` se entrega **sin servidores**. Ejemplo de entrada (los valores reales salen del descubrimiento y
deben aprobarse):

```json
"servers": [{"alias": "buro-desa", "server": "<host>\\<instancia>,<puerto>", "databases": ["BG_BURO_RESP"],
             "schemas": ["dbo"], "environment": "desarrollo"}]
```

Identidad recomendada (la crea el DBA; el MCP no cambia permisos): login dedicado o grupo AD con `VIEW DEFINITION`
en la base (y, solo si se habilitan jobs, `SQLAgentReaderRole` en msdb). Sin db_owner ni sysadmin.

Relación código ↔ SQL (sin herramienta nueva): `list_files`/`read_file` sobre el repositorio (Web.config,
clases con `SqlCommand`/`CommandType.StoredProcedure`) → nombre del SP → `sql_get_stored_procedure`,
`sql_get_sp_parameters`, `sql_get_sp_dependencies` y `sql_analyze_sp` → `sql_get_table_schema`.

Descubrimiento de configuración: `diagnostics\discover_sql_config.py` (pide el PAT con getpass) lista las
conexiones de los `.config` de los repositorios Buró sin credenciales, y las referencias a los SP del spike, en
`%LOCALAPPDATA%\MCP-LOCAL-AZUREBG\sql\discovery.json`.

## Bases de datos Blue Demon (v0.11, deshabilitado por defecto)

Paquete `db_connector/`, capacidad «Bases de datos (Blue Demon)» del panel (`BD_ENABLE_DATABASES=1`, frase
`HABILITAR-BD`). Independiente de `sql_*`: no usa `sql_policy.json` ni sus credenciales. Los perfiles se
administran en la sección **Bases de datos** del panel y se guardan sin secretos en
`%LOCALAPPDATA%\BlueDemon\databases\profiles.json` (copia del anterior en cada cambio). La contraseña de cada
perfil va al Administrador de credenciales como `BlueDemon-DB:<perfil>`. El MCP relee perfiles y contraseña en
cada llamada: activar, desactivar o editar perfiles no exige reiniciar. Habilitar la capacidad sí.

| Herramienta | Nivel | Qué hace |
|---|---|---|
| `db_list_profiles` | — | Perfiles habilitados (ambiente, bases, esquemas, niveles); sin host, usuario ni SQL |
| `db_health_check` | metadata | Versión, cifrado, privilegios de la identidad |
| `db_list_objects` | metadata | Tablas, vistas, procedimientos o funciones; paginado |
| `db_describe_table` | metadata | Columnas, claves, índices; marca columnas no consultables |
| `db_get_definition` | metadata | Definición de procedimiento, vista o función (secretos redactados) |
| `db_named_query` | named_queries | Consulta registrada por el administrador, parámetros tipados |
| `db_query` | structured_query | Consulta estructurada en JSON sobre objetos de la lista `objects`; sin SQL en texto |

Reglas fijas: `Encrypt=yes` y `TrustServerCertificate=no` siempre (claves para cambiarlos se rechazan);
`host_name_in_certificate` solo con ODBC Driver 18 (sigue validando la cadena); identidad con permisos de escritura
o administración rechazada en cada conexión; transacción revertida al cerrar; `LOCK_TIMEOUT`, tiempo de consulta,
filas (máx. 200), tamaño de celda y de respuesta y consultas por minuto limitados por perfil; columnas sensibles
excluidas (nombre, clasificación de SQL Server o lista del perfil) y valores con forma de correo o de número largo
ocultos; PROD solo admite `metadata` y habilitarlo pide `HABILITAR-BD-PROD`. Auditoría sin valores de filtros,
parámetros ni filas en `%LOCALAPPDATA%\BlueDemon\databases\audit.jsonl`. Prueba de conexión desde el panel:
`python -m db_connector --test <perfil>` (sin lectura de datos).

Identidad recomendada por perfil: login dedicado con `VIEW DEFINITION` y `SELECT` solo sobre las vistas
autorizadas, sin `EXECUTE`, `db_datareader` global, `db_owner` ni escritura. Validar con el DBA y con Seguridad de
la Información antes de usar datos reales; los datos personales de clientes no deben llegar al modelo.

### Excepción TLS por perfil (deshabilitada por defecto)

Sin excepción, el perfil usa validación estricta. La excepción vale solo para el perfil donde se registra (no hay
opción global ni herencia) y `Encrypt=yes` es obligatorio en todos los modos:

| Modo | Ambientes | Plazo máx. | Driver | Qué hace |
|---|---|---|---|---|
| `pinned` | DEV, CERT | 30 días | ODBC 18.1+ | `ServerCertificate=<archivo>`: acepta solo ese certificado exacto (SHA-256 aprobado) |
| `trust_server_certificate` | DEV | 7 días | 17 o 18 | `TrustServerCertificate=yes`: cifra pero **no verifica la identidad del servidor** |

- PROD nunca admite excepción. Claves sueltas como `trust_server_certificate` o `encrypt` siguen rechazadas.
- Se activa solo desde el panel (botón **TLS** del perfil): motivo, referencia de autorización, rol que autoriza,
  fechas (vigente hoy) y la frase `EXCEPCION-TLS-<id>`. El guardado normal del perfil no puede crearla ni quitarla.
- Al vencer `expires_at`, la siguiente llamada usa modo estricto sin reinicio (reversión automática).
- Bitácora: `%LOCALAPPDATA%\BlueDemon\databases\tls_exceptions.jsonl` (alta, baja y vencimiento, con usuario de
  Windows). `audit.jsonl` registra `tls_mode` en cada llamada; `db_health_check` y `db_list_profiles` muestran la
  excepción y su advertencia.
- `pinned`: el certificado se guarda en `%LOCALAPPDATA%\BlueDemon\databases\certs\<id>.cer` y se comprueba su
  SHA-256 en cada conexión; si no coincide o falta el driver 18.1, el perfil falla cerrado.
- Riesgo de `trust_server_certificate`: un equipo que suplante al servidor en la red puede recibir el login del
  perfil. Usar solo con login dedicado de solo lectura y cambiar su contraseña (DBA) al terminar la excepción.
- Laboratorio local (sin servidor real): `python diagnostics\tls_lab.py` (casos `excepcion_trust` y
  `excepcion_vencida`).
- Rollback: retirar la excepción en el panel (o esperar su vencimiento). Para volver al código anterior, retirar
  primero todas las excepciones: la versión previa rechaza un perfil con `tls.exception` (falla cerrado).

## Pruebas

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -t . -v
```

Solo usan `unittest` y respuestas HTTP simuladas (sin red): autenticación, errores HTTP, allowlist,
rutas maliciosas, archivos grandes/binarios, paginación, límites, ausencia de escritura, y arranque
real de `server.py` por stdio con verificación del registro de herramientas.

## Actualizar las herramientas en ChatGPT

1. Detener el túnel (Ctrl+C) y volver a ejecutar `.\start-mcp.ps1`.
2. En ChatGPT, *Configuración → Conectores* (`https://chatgpt.com/#settings/Connectors`), abrir el
   conector del túnel y usar la opción de actualizar/refrescar acciones para que liste las herramientas nuevas.
3. Verificar con `health_check`: `version` = `0.5.0`, `azure_devops` = `credential_present`,
   `read_file_enabled` y `boards_enabled` según lo elegido, `azure_boards` = `credential_present` si se
   habilitó Boards. Con `-EnableBoardsWrite`: `boards_write_enabled` = `true`,
   `real_write_requests_allowed` = `true`, `write_approval` = `local_windows_dialog`,
   `mode` = `read_write_with_local_approval` y `boards_write_unavailable_reasons` = `[]`. Si
   `boards_write_enabled` es `false`, la lista de motivos indica qué falta.
4. Confirmar que el conector lista `create_work_item`, `update_work_item`, `add_work_item_comment` y
   `link_work_items` además de las herramientas de lectura.
5. v0.7: `repos_scope` = `multi_project` con `-EnableReposMultiProject` (`project` = `null`,
   `allowed_repositories` según la política) o `single_project` sin ella; `find_work_item_repositories` aparece
   solo con multiproyecto y Boards habilitados.
6. v0.6.0: `version` = `0.6.0`; `pipelines_enabled`, `pull_requests_enabled` y `sonar_enabled` según las
   opciones; `azure_pipelines` y `sonar` = `credential_present`; `devops_write_enabled` según
   `-EnableDevOpsWrite` y `devops_real_write_requests_allowed` = `false`.

Los nombres exactos de las opciones de la interfaz de ChatGPT pueden variar; validar con el administrador.

## Rollback

v0.11 (Bases de datos) sin tocar código: desactivar la capacidad «Bases de datos (Blue Demon)» y reiniciar, o
deshabilitar los perfiles en el panel. Retirar el código: borrar `db_connector\`, `control_center\databases.py` y
`tests\test_db_connector.py`; restaurar `server.py`, `control_center\app.py`, `control_center\connectors\azurebg.py`,
`control_center\static\*` y la documentación desde
`%LOCALAPPDATA%\MCP-LOCAL-AZUREBG\control-center\backups\db-connector-20261213-210352\`. Datos locales:
`%LOCALAPPDATA%\BlueDemon\databases\` y las credenciales `BlueDemon-DB:*` (eliminar desde el panel).

v0.10 (SQL) sin tocar código: iniciar sin `-EnableSqlMetadata` o dejar `servers` vacío en `sql_policy.json`.
Retirar el código: borrar `sql_metadata.py`, `sql_policy.json`, `tests\test_sql_metadata.py` y
`diagnostics\discover_sql_config.py`; en `server.py` quitar `import sql_metadata`, `SQL_ENV`, los parámetros
`enable_sql`/`sql_client_provider`, el bloque de herramientas `sql_*`, las claves `sql_*` de `health_check` y volver
`VERSION` a `0.9.1`; en `start-mcp.ps1` quitar `-EnableSqlMetadata` y sus bloques; en `tests\test_launcher.py` las
dos pruebas SQL. Opcional: `.venv\Scripts\python.exe -m pip uninstall pyodbc`.

v0.9 (Wiki) sin tocar código: iniciar sin `-EnableWiki` ni `-EnableWikiWrite`, o vaciar `write_paths` en
`wiki_policy.json`. Retirar el código: borrar `azure_wiki.py`, `wiki_policy.json` y `tests\test_azure_wiki.py`;
en `server.py` quitar `import azure_wiki`, `WIKI_ENV`/`WIKI_WRITE_ENV`, los parámetros `enable_wiki`,
`enable_wiki_write` y `wiki_client_provider`, el bloque `wiki_status`, las claves `wiki_*` de `health_check` y los
bloques de herramientas Wiki, y volver `VERSION` a `0.8.0`; en `azure_boards_write.py` volver al título fijo del
diálogo; en `start-mcp.ps1` quitar las opciones y bloques Wiki; en `tests\test_launcher.py` quitar las dos
pruebas Wiki. La auditoría está en `%LOCALAPPDATA%\MCP-LOCAL-AZUREBG\wiki-write`.

v0.8 (credenciales unificadas y Sonar multiproyecto): no hay copia de los archivos v0.7. Para volver a PAT por
módulo sin cambiar código, ejecute `server.py`/`tunnel-client` con las variables específicas definidas (tienen
prioridad sobre `AZURE_DEVOPS_PAT`). Revertir el código: en `azure_devops.py` quitar `LEGACY_PAT_ENVS`,
`devops_pat` y `devops_pat_source`, y volver a `os.environ.get(<variable del módulo>)` en `azure_boards.py`,
`azure_boards_write.py`, `azure_pipelines.py` y `devops_write.py`; en `sonar.py` volver al esquema
`organization` + `projects` (eliminar descubrimiento y `list_sonar_projects`); en `start-mcp.ps1` restaurar los
prompts por módulo; borrar `tests\test_credentials.py` y `tests\test_launcher.py`.

v0.7 sin tocar código: iniciar sin `-EnableReposMultiProject` (vuelve al modo de un solo proyecto) o
restringir `repos_policy.json`. Retirar el código: borrar `repos_policy.json`, `repo_links.py` y
`tests\test_repos_multiproject.py`; en `azure_devops.py` quitar el bloque "modo multiproyecto", los parámetros
`policy`/`clock`/`project` y `_repository_index`/`_target`/`_scope` (volviendo a `validate_repository`); en
`server.py` quitar el parámetro `project` de las herramientas de Repos, `find_work_item_repositories` y las claves
`repos_scope`/`repos_allowed_projects`; en `start-mcp.ps1` la opción `-EnableReposMultiProject`; restaurar en las
pruebas las aserciones previas sobre `project`. No hay copia de los archivos v0.6.0.

v0.6.0 sin tocar código: iniciar sin `-EnablePipelines`, `-EnablePullRequests`, `-EnableSonar` ni
`-EnableDevOpsWrite` (las herramientas no se registran). Retirar el código: borrar `devops_http.py`,
`azure_pipelines.py`, `azure_pull_requests.py`, `sonar.py`, `devops_write.py`, `devops_policy.json`,
`sonar_policy.json`, `devops_write_policy.json` y `tests\test_azure_pipelines.py`, `tests\test_sonar.py`,
`tests\test_azure_pull_requests.py`, `tests\test_devops_write.py`; en `server.py` quitar los cuatro imports,
los parámetros y bloques `enable_pipelines`/`enable_pull_requests`/`enable_sonar`/`enable_devops_write` y las
claves nuevas de `health_check`; en `tests\test_server.py` quitar `DevOpsRegistrationTests` y
`test_stdio_devops_read_modules_without_credentials`; en `start-mcp.ps1` las cuatro opciones nuevas. No hay
copia de los archivos v0.5.0 (la carpeta no está bajo control de versiones).

Desactivar la escritura en Boards sin tocar código: iniciar sin `-EnableBoardsWrite` (las herramientas no se
registran). Retirarla por completo: borrar `azure_boards_write.py`, `boards_write_policy.json` y
`tests\test_azure_boards_write.py`; en `server.py` quitar el `import azure_boards_write`, el bloque
el bloque `write_status`/`if write_registered:`, los parámetros `enable_boards_write`/
`boards_write_client_provider` y las claves de escritura de `health_check`; en `tests\test_server.py` quitar
`BoardsWriteRegistrationTests` y las dos pruebas stdio de escritura. La auditoría está en
`%LOCALAPPDATA%\MCP-LOCAL-AZUREBG\boards-write` (revisar antes de borrar). Revocar el PAT de escritura si se
emitió. Restringir sin tocar código: reducir `allowed_operations` en `boards_write_policy.json`. No hay copia
de los archivos v0.4.0 (la carpeta no está bajo control de versiones).

Desactivar Boards sin tocar código: iniciar sin `-EnableBoards` (las herramientas no se registran) o
poner `"denied_projects": ["*"]` en `boards_policy.json`. Revocar el PAT de Boards si no se usará.

Retirar el código de Boards (volver a la v0.2.0 de `server.py`):

```powershell
Copy-Item .\backup\server.py.v0.2.0 .\server.py -Force
Remove-Item .\azure_boards.py, .\boards_policy.json, .\tests\test_azure_boards.py -Force
```

Tras eso, quitar en `tests\test_server.py` la clase `BoardsRegistrationTests`, la prueba
`test_stdio_boards_flag_without_pat` y el `import azure_boards`. `start-mcp.ps1` conserva la opción
`-EnableBoards`; sin ella se comporta como antes y no requiere los archivos de Boards. No existe copia previa
de `start-mcp.ps1` ni de `README.md` y la carpeta no está bajo control de versiones.

Volver al servidor inicial (solo health_check):

```powershell
Copy-Item .\backup\server.py.orig .\server.py -Force
Remove-Item .\azure_devops.py, .\start-mcp.ps1, .\README.md -Force
Remove-Item .\tests -Recurse -Force
```

El perfil del túnel no fue modificado, por lo que no requiere rollback. Revocar el PAT en Azure DevOps
si ya no se usará.
