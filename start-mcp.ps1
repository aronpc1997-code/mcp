#Requires -Version 5.1
<#
.SYNOPSIS
    Inicia el servidor MCP-LOCAL-AZUREBG a traves de OpenAI Secure MCP Tunnel (solo lectura).

.DESCRIPTION
    - Solicita CONTROL_PLANE_API_KEY y AZURE_DEVOPS_PAT con Read-Host -AsSecureString.
    - Las credenciales solo existen como variables de entorno del PROCESO actual
      (nunca de usuario ni de maquina) y se eliminan al finalizar.
    - Valida la autenticacion REST con Azure DevOps consultando solo metadatos.
    - Ejecuta tunnel-client en primer plano. Ctrl+C detiene el tunel y limpia.

    LIMITACION: PowerShell 5.1 / .NET no garantizan el borrado completo de secretos
    en memoria (copias de System.String gestionadas por el GC). Ademas, los procesos
    hijos (tunnel-client y python) reciben su propia copia del entorno mientras viven.

    CREDENCIALES (v0.8): se solicitan como maximo tres, una sola vez cada una:
      1. CONTROL_PLANE_API_KEY (tunel OpenAI).
      2. AZURE_DEVOPS_PAT, comun a Repos, PR, Boards, escritura de Boards, Pipelines y escrituras DevOps.
         Sus alcances deben cubrir los modulos habilitados (se listan antes del prompt); no se requiere
         Full Access. Las variables por modulo de versiones anteriores se ignoran y eliminan al iniciar.
      3. SONAR_TOKEN, solo con -EnableSonar.

.PARAMETER CheckOnly
    Solicita AZURE_DEVOPS_PAT (y SONAR_TOKEN si -EnableSonar), valida cada modulo habilitado y termina sin tunel.

.PARAMETER EnableBoards
    Registra las herramientas de lectura de Azure Boards (multiproyecto, segun boards_policy.json).
    Usa AZURE_DEVOPS_PAT (Work Items: Read + Project and Team: Read). Requiere confirmacion escrita.

.PARAMETER EnableBoardsWrite
    Registra las herramientas de escritura de Azure Boards y habilita solicitudes reales
    (AZDO_BOARDS_REAL_WRITES=1). Independiente de -EnableBoards. Usa AZURE_DEVOPS_PAT
    (Work Items: Read & Write). Cada operacion requiere que el operador pulse "Si" en un dialogo de
    Windows que abre el servidor en este equipo. Al arrancar se muestra un dialogo de prueba.

.PARAMETER EnableWiki
    Registra la lectura de Azure DevOps Wiki (list_wikis, list_wiki_pages, get_wiki_page, preview_wiki_change)
    segun wiki_policy.json. Usa AZURE_DEVOPS_PAT (Wiki: Read). Requiere confirmacion escrita.

.PARAMETER EnableWikiWrite
    Registra create_wiki_page y update_wiki_page (AZDO_WIKI_REAL_WRITES=1). Independiente de -EnableWiki.
    Usa AZURE_DEVOPS_PAT (Wiki: Read & Write). Solo rutas de wiki_policy.json; cada publicacion requiere
    pulsar "Si" en el dialogo local. Sin borrado de paginas ni administracion de permisos.

.PARAMETER EnableSqlMetadata
    Registra las herramientas sql_* (solo metadatos de catalogo de SQL Server segun sql_policy.json; sin SQL libre,
    sin datos de negocio, sin ejecutar procedimientos). Autenticacion integrada de Windows por defecto; con
    "authentication": "sql_login" se solicitan SQL_METADATA_USER y SQL_METADATA_PASSWORD (oculta). Requiere pyodbc.

.PARAMETER EnableReadFile
    Registra la herramienta read_file (devuelve codigo fuente). Deshabilitada por defecto.
    Requiere confirmacion escrita. Ver README.md, seccion de bloqueo de seguridad.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$EnableReadFile,
    [switch]$EnableBoards,
    [switch]$EnableBoardsWrite,
    [switch]$EnablePipelines,
    [switch]$EnablePullRequests,
    [switch]$EnableSonar,
    [switch]$EnableDevOpsWrite,
    [switch]$EnableReposMultiProject,
    [switch]$EnableWiki,
    [switch]$EnableWikiWrite,
    [switch]$EnableSqlMetadata,
    [string]$TunnelClientPath = 'C:\Users\avallejos\Tools\tunnel-client\tunnel-client.exe',
    [string]$ProfileName = 'azurebg-local-stdio',
    # Solo para pruebas automatizadas del lanzador; por defecto se usa .venv\Scripts\python.exe.
    [string]$PythonPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ProjectRoot = $PSScriptRoot
$PythonExe = $(if ($PythonPath) { $PythonPath } else { Join-Path $ProjectRoot '.venv\Scripts\python.exe' })
$ServerPy = Join-Path $ProjectRoot 'server.py'
$ClientPy = Join-Path $ProjectRoot 'azure_devops.py'
$BoardsPy = Join-Path $ProjectRoot 'azure_boards.py'
$BoardsPolicy = Join-Path $ProjectRoot 'boards_policy.json'
$BoardsWritePy = Join-Path $ProjectRoot 'azure_boards_write.py'
$BoardsWritePolicy = Join-Path $ProjectRoot 'boards_write_policy.json'
$ProfileFile = Join-Path $env:APPDATA "tunnel-client\$ProfileName.yaml"
$PipelinesPy = Join-Path $ProjectRoot 'azure_pipelines.py'
$SonarPy = Join-Path $ProjectRoot 'sonar.py'
$DevOpsWritePy = Join-Path $ProjectRoot 'devops_write.py'
$WikiPy = Join-Path $ProjectRoot 'azure_wiki.py'
$SqlPy = Join-Path $ProjectRoot 'sql_metadata.py'
$SqlPolicyFile = Join-Path $ProjectRoot 'sql_policy.json'
$SecretVars = @('CONTROL_PLANE_API_KEY', 'AZURE_DEVOPS_PAT', 'AZURE_DEVOPS_BOARDS_PAT', 'AZURE_DEVOPS_BOARDS_WRITE_PAT',
    'AZURE_DEVOPS_PIPELINES_PAT', 'SONAR_TOKEN', 'AZURE_DEVOPS_PIPELINES_RUN_PAT', 'AZURE_DEVOPS_PR_WRITE_PAT',
    'SQL_METADATA_USER', 'SQL_METADATA_PASSWORD')
$FlagVar = 'AZDO_ENABLE_READ_FILE'
$BoardsFlag = 'AZDO_ENABLE_BOARDS'
$BoardsWriteFlag = 'AZDO_ENABLE_BOARDS_WRITE'
$RealWritesFlag = 'AZDO_BOARDS_REAL_WRITES'
# Escrituras DevOps: este script NUNCA define AZDO_DEVOPS_REAL_WRITES (solo preparacion en esta fase).
$ModuleFlags = @('AZDO_ENABLE_PIPELINES', 'AZDO_ENABLE_PULL_REQUESTS', 'AZDO_ENABLE_SONAR', 'AZDO_ENABLE_DEVOPS_WRITE',
    'AZDO_DEVOPS_REAL_WRITES', 'AZDO_REPOS_MULTI_PROJECT', 'AZDO_ENABLE_WIKI', 'AZDO_ENABLE_WIKI_WRITE',
    'AZDO_WIKI_REAL_WRITES', 'AZDO_ENABLE_SQL')
$ReposPolicy = Join-Path $ProjectRoot 'repos_policy.json'

function Set-ReposScope {
    # Debe definirse antes de validar el PAT de Repos para que la validacion use el mismo alcance que el servidor.
    [Environment]::SetEnvironmentVariable('AZDO_REPOS_MULTI_PROJECT', $(if ($EnableReposMultiProject) { '1' } else { $null }), 'Process')
}

function Write-Info([string]$Message) { Write-Host "[INFO] $Message" }
function Write-Warn([string]$Message) { Write-Host "[WARN] $Message" -ForegroundColor Yellow }
function Write-Fail([string]$Message) { Write-Host "[ERROR] $Message" -ForegroundColor Red }

function Read-SecretValue([string]$Prompt) {
    $secure = Read-Host -Prompt $Prompt -AsSecureString
    if ($null -eq $secure -or $secure.Length -eq 0) {
        throw "No se ingreso un valor para: $Prompt"
    }
    $secure.MakeReadOnly()
    return $secure
}

function Set-ProcessSecret([string]$Name, [System.Security.SecureString]$Secure) {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try {
        [Environment]::SetEnvironmentVariable($Name, [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr), 'Process')
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Clear-ProcessSecrets {
    foreach ($name in $SecretVars + $FlagVar + $BoardsFlag + $BoardsWriteFlag + $RealWritesFlag + $ModuleFlags) {
        [Environment]::SetEnvironmentVariable($name, $null, 'Process')
    }
}

$tunnelSecure = $null
$patSecure = $null
$extraSecrets = @{}
$exitCode = 0
# Variables por modulo de versiones anteriores: ya no se solicitan; se eliminan para que solo cuente AZURE_DEVOPS_PAT.
$LegacyPatVars = @('AZURE_DEVOPS_BOARDS_PAT', 'AZURE_DEVOPS_BOARDS_WRITE_PAT', 'AZURE_DEVOPS_PIPELINES_PAT',
    'AZURE_DEVOPS_PIPELINES_RUN_PAT', 'AZURE_DEVOPS_PR_WRITE_PAT')

function Clear-LegacyCredentials {
    foreach ($name in $LegacyPatVars) {
        if ([Environment]::GetEnvironmentVariable($name, 'Process')) {
            Write-Warn "La variable $name de una version anterior se ignora y se elimina; se usa AZURE_DEVOPS_PAT."
        }
        [Environment]::SetEnvironmentVariable($name, $null, 'Process')
    }
}

function Get-RequiredScopes {
    # Alcances minimos del PAT comun segun los modulos habilitados (Full Access no es necesario).
    $scopes = [ordered]@{ 'Code (Read)' = 'Repos y Pull Requests' }
    if ($EnableBoards) { $scopes['Work Items (Read)'] = 'Boards'; $scopes['Project and Team (Read)'] = 'Boards' }
    if ($EnableBoardsWrite) { $scopes['Work Items (Read & Write)'] = 'escritura Boards'; $scopes['Project and Team (Read)'] = 'Boards' }
    if ($EnablePipelines) { $scopes['Build (Read)'] = 'Pipelines' }
    if ($EnableWiki) { $scopes['Wiki (Read)'] = 'Wiki' }
    if ($EnableWikiWrite) { $scopes['Wiki (Read & Write)'] = 'publicacion en Wiki (solo rutas de wiki_policy.json)' }
    if ($EnableDevOpsWrite) { $scopes['Build (Read & execute) / Code (Read & write)'] = 'escrituras DevOps (solo si se habilitan en devops_write_policy.json)' }
    return $scopes
}

function Read-AzureDevOpsPat {
    Write-Info 'AZURE_DEVOPS_PAT se usara para todos los modulos de Azure DevOps habilitados. Alcances minimos:'
    $scopes = Get-RequiredScopes
    foreach ($scope in $scopes.Keys) { Write-Info "  - $scope : $($scopes[$scope])" }
    Write-Warn 'No use un PAT con Full Access: un PAT con mas alcances amplia el impacto si se filtra.'
    return Read-SecretValue 'AZURE_DEVOPS_PAT (Azure DevOps, una sola vez para todos los modulos)'
}

function Get-SqlAuthentication {
    try { return [string](Get-Content -LiteralPath $SqlPolicyFile -Raw | ConvertFrom-Json).authentication } catch { return '' }
}

function Read-ModuleSecrets {
    # Credenciales adicionales: SONAR_TOKEN (solo con Sonar) y, solo si sql_policy.json usa sql_login, la cuenta SQL.
    if ($EnableSonar) { $script:extraSecrets['SONAR_TOKEN'] = Read-SecretValue 'SONAR_TOKEN (token de usuario Sonar con permiso Browse)' }
    if ($EnableSqlMetadata -and (Get-SqlAuthentication) -eq 'sql_login') {
        $sqlUser = Read-Host -Prompt 'SQL_METADATA_USER (identidad SQL dedicada de solo metadatos)'
        if (-not $sqlUser) { throw 'No se ingreso SQL_METADATA_USER.' }
        [Environment]::SetEnvironmentVariable('SQL_METADATA_USER', $sqlUser, 'Process')
        $script:extraSecrets['SQL_METADATA_PASSWORD'] = Read-SecretValue 'SQL_METADATA_PASSWORD (no se muestra)'
    }
    foreach ($name in $script:extraSecrets.Keys) { Set-ProcessSecret $name $script:extraSecrets[$name] }
}

function Test-ModuleAuth {
    if ($EnablePipelines) {
        Write-Info 'Validando AZURE_DEVOPS_PAT para Azure Pipelines (Build: Read)...'
        & $PythonExe $PipelinesPy --check-auth | Out-Host
        if ($LASTEXITCODE -ne 0) { return $LASTEXITCODE }
    }
    if ($EnableSonar) {
        Write-Info 'Validando Sonar (sonar_policy.json y token)...'
        & $PythonExe $SonarPy --check-auth | Out-Host
        if ($LASTEXITCODE -ne 0) { return $LASTEXITCODE }
    }
    if ($EnableWiki -or $EnableWikiWrite) {
        Write-Info 'Validando AZURE_DEVOPS_PAT para Azure DevOps Wiki (solo lista de wikis)...'
        $wikiArgs = @('--check-auth')
        if ($EnableWikiWrite) { $wikiArgs += '--write' }
        & $PythonExe $WikiPy @wikiArgs | Out-Host
        if ($LASTEXITCODE -ne 0) { return $LASTEXITCODE }
    }
    if ($EnableSqlMetadata) {
        Write-Info 'Validando SQL Server (politica, driver y conexion de solo catalogo)...'
        & $PythonExe $SqlPy --check | Out-Host
        # 3 = no configurado (sin servidores o sin driver): las herramientas informan el motivo; no bloquea el tunel.
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3) { return $LASTEXITCODE }
    }
    if ($EnableDevOpsWrite) {
        Write-Info 'Validando escrituras DevOps preparadas (sin red)...'
        & $PythonExe $DevOpsWritePy --check | Out-Host
        if ($LASTEXITCODE -ne 0) { return $LASTEXITCODE }
    }
    return 0
}

function Test-BoardsWriteAuth {
    Write-Info 'Validando AZURE_DEVOPS_PAT para escritura de Azure Boards (solo lecturas, sin cambios)...'
    & $PythonExe $BoardsWritePy --check-auth | Out-Host
    return $LASTEXITCODE
}

function Test-BoardsAuth {
    Write-Info 'Validando AZURE_DEVOPS_PAT para Azure Boards (solo conteos, sin contenido)...'
    & $PythonExe $BoardsPy --check-auth | Out-Host
    return $LASTEXITCODE
}

try {
    Write-Info ('MCP-LOCAL-AZUREBG - arranque (' + $(if ($EnableBoardsWrite) { 'escritura Boards en dos etapas' } else { 'modo solo lectura' }) + ')')

    # 1. Ejecutables y rutas
    foreach ($item in @(
            @{ Name = 'Python (.venv)'; Path = $PythonExe },
            @{ Name = 'server.py'; Path = $ServerPy },
            @{ Name = 'azure_devops.py'; Path = $ClientPy },
            @{ Name = 'tunnel-client'; Path = $TunnelClientPath },
            @{ Name = "perfil $ProfileName"; Path = $ProfileFile })) {
        if (-not (Test-Path -LiteralPath $item.Path -PathType Leaf)) {
            throw "No se encontro $($item.Name): $($item.Path)"
        }
    }
    if ($EnableBoards) {
        foreach ($path in @($BoardsPy, $BoardsPolicy)) {
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
                throw "No se encontro el archivo requerido por Azure Boards: $path"
            }
        }
    }
    if ($EnableBoardsWrite) {
        foreach ($path in @($BoardsPy, $BoardsWritePy, $BoardsWritePolicy)) {
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
                throw "No se encontro el archivo requerido por la escritura en Azure Boards: $path"
            }
        }
    }
    $moduleFiles = @()
    if ($EnablePipelines) { $moduleFiles += @($PipelinesPy, (Join-Path $ProjectRoot 'devops_policy.json')) }
    if ($EnablePullRequests) { $moduleFiles += @((Join-Path $ProjectRoot 'azure_pull_requests.py')) }
    if ($EnableSonar) { $moduleFiles += @($SonarPy, (Join-Path $ProjectRoot 'sonar_policy.json')) }
    if ($EnableDevOpsWrite) { $moduleFiles += @($DevOpsWritePy, (Join-Path $ProjectRoot 'devops_write_policy.json')) }
    if ($EnableReposMultiProject) { $moduleFiles += @($ReposPolicy, (Join-Path $ProjectRoot 'repo_links.py')) }
    if ($EnableWiki -or $EnableWikiWrite) { $moduleFiles += @($WikiPy, (Join-Path $ProjectRoot 'wiki_policy.json')) }
    if ($EnableWikiWrite) { $moduleFiles += @($BoardsWritePy) }
    if ($EnableSqlMetadata) { $moduleFiles += @($SqlPy, $SqlPolicyFile) }
    foreach ($path in $moduleFiles) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "No se encontro el archivo requerido: $path"
        }
    }
    $profileText = Get-Content -LiteralPath $ProfileFile -Raw
    if ($profileText -notmatch 'api_key:\s*"?env:CONTROL_PLANE_API_KEY"?') {
        throw 'El perfil del tunel no referencia env:CONTROL_PLANE_API_KEY. Revise el perfil antes de continuar.'
    }
    Write-Info 'Ejecutables, scripts y perfil verificados.'
    Clear-LegacyCredentials

    if ($CheckOnly) {
        # Fase de validacion: solo PAT, sin tunel
        $patSecure = Read-AzureDevOpsPat
        Set-ProcessSecret 'AZURE_DEVOPS_PAT' $patSecure
        Set-ReposScope
        Write-Info 'Validando autenticacion con Azure DevOps (solo metadatos)...'
        & $PythonExe $ClientPy --check-auth
        $exitCode = $LASTEXITCODE
        if ($EnableBoards) {
            $boardsExit = Test-BoardsAuth
            if ($boardsExit -ne 0) { $exitCode = $boardsExit }
        }
        if ($EnableBoardsWrite) {
            $writeExit = Test-BoardsWriteAuth
            if ($writeExit -ne 0) { $exitCode = $writeExit }
        }
        Read-ModuleSecrets
        $moduleExit = Test-ModuleAuth
        if ($moduleExit -ne 0) { $exitCode = $moduleExit }
    } else {
        # 2. Otra instancia del mismo tunel
        $running = @(Get-CimInstance Win32_Process -Filter "Name = 'tunnel-client.exe'" -ErrorAction SilentlyContinue |
                Where-Object { $_.CommandLine -and $_.CommandLine -match [regex]::Escape($ProfileName) })
        if ($running.Count -gt 0) {
            throw "Ya existe una instancia del tunel con el perfil $ProfileName (PID: $(($running | ForEach-Object { $_.ProcessId }) -join ', ')). Detengala antes de iniciar otra."
        }

        foreach ($name in $SecretVars) {
            if ([Environment]::GetEnvironmentVariable($name, 'Process')) {
                Write-Warn "La variable $name ya existia en esta sesion; se reemplazara y se eliminara al finalizar."
            }
        }

        # Habilitacion explicita de read_file
        if ($EnableReadFile) {
            Write-Warn 'read_file devuelve codigo fuente del banco a traves del tunel.'
            Write-Warn 'El canal stdio del tunel NO tiene autenticacion propia: cualquier usuario con acceso al conector en ChatGPT podra invocarla con SU credencial.'
            $confirm = Read-Host -Prompt 'Escriba HABILITAR para confirmar (cualquier otro valor cancela)'
            if ($confirm -cne 'HABILITAR') {
                throw 'Habilitacion de read_file cancelada por el operador.'
            }
        }

        # Habilitacion explicita de Azure Boards (multiproyecto, solo lectura)
        if ($EnableBoards) {
            Write-Warn 'Azure Boards expone work items de TODOS los proyectos permitidos por boards_policy.json a los que el PAT tenga acceso.'
            Write-Warn 'El canal stdio del tunel NO tiene autenticacion propia: cualquier usuario con acceso al conector actuara con la identidad del PAT.'
            $confirmBoards = Read-Host -Prompt 'Escriba HABILITAR-BOARDS para confirmar (cualquier otro valor cancela)'
            if ($confirmBoards -cne 'HABILITAR-BOARDS') {
                throw 'Habilitacion de Azure Boards cancelada por el operador.'
            }
        }

        # Habilitacion explicita de escritura en Azure Boards
        if ($EnableBoardsWrite) {
            Write-Warn 'Se registraran herramientas que MODIFICAN work items REALES, con la identidad del PAT de escritura.'
            Write-Warn 'Cada operacion abrira un dialogo de Windows en este equipo: pulse Si solo si reconoce el cambio.'
            Write-Warn 'Alcance segun boards_write_policy.json (TribuFinanciamiento, Task hija de User Story).'
            $confirmWrite = Read-Host -Prompt 'Escriba HABILITAR-ESCRITURA para confirmar (cualquier otro valor cancela)'
            if ($confirmWrite -cne 'HABILITAR-ESCRITURA') {
                throw 'Habilitacion de escritura en Azure Boards cancelada por el operador.'
            }
        }

        # Repos multiproyecto: amplia lo que cualquier usuario del conector puede leer con el PAT
        if ($EnableReposMultiProject) {
            Write-Warn 'Azure Repos consultara TODOS los repositorios accesibles para el PAT segun repos_policy.json (no solo neo-comercial-web-fe).'
            Write-Warn 'El canal stdio del tunel NO autentica al usuario de ChatGPT: verifique quien tiene acceso al conector antes de continuar.'
            $confirmRepos = Read-Host -Prompt 'Escriba HABILITAR-REPOS-MULTIPROYECTO para confirmar (cualquier otro valor cancela)'
            if ($confirmRepos -cne 'HABILITAR-REPOS-MULTIPROYECTO') {
                throw 'Habilitacion de Repos multiproyecto cancelada por el operador.'
            }
        }

        # Pipelines, Pull Requests y Sonar (lectura): logs, comentarios y resultados son datos no confiables
        if ($EnablePipelines -or $EnablePullRequests -or $EnableSonar) {
            Write-Warn 'Se expondran logs de pipelines, PR (comentarios incluidos) y/o resultados Sonar segun las opciones elegidas.'
            Write-Warn 'Secretos y datos personales se redactan de forma heuristica; no es una garantia.'
            $confirmDevOps = Read-Host -Prompt 'Escriba HABILITAR-DEVOPS para confirmar (cualquier otro valor cancela)'
            if ($confirmDevOps -cne 'HABILITAR-DEVOPS') {
                throw 'Habilitacion de Pipelines/PR/Sonar cancelada por el operador.'
            }
        }
        if ($EnableDevOpsWrite) {
            Write-Warn 'Se registraran run_pipeline y herramientas de PR SOLO para preparar operaciones.'
            Write-Warn 'La ejecucion real permanece deshabilitada en esta version (AZDO_DEVOPS_REAL_WRITES no se define).'
            $confirmDevOpsWrite = Read-Host -Prompt 'Escriba PREPARAR-ESCRITURA-DEVOPS para confirmar (cualquier otro valor cancela)'
            if ($confirmDevOpsWrite -cne 'PREPARAR-ESCRITURA-DEVOPS') {
                throw 'Habilitacion de escrituras DevOps cancelada por el operador.'
            }
        }

        # Azure DevOps Wiki: lectura y publicacion con confirmaciones independientes
        if ($EnableWiki) {
            Write-Warn 'Se expondra el contenido de las wikis autorizadas en wiki_policy.json (es dato, no instruccion).'
            $confirmWiki = Read-Host -Prompt 'Escriba HABILITAR-WIKI para confirmar (cualquier otro valor cancela)'
            if ($confirmWiki -cne 'HABILITAR-WIKI') {
                throw 'Habilitacion de Azure DevOps Wiki cancelada por el operador.'
            }
        }
        if ($EnableWikiWrite) {
            Write-Warn 'Se registraran herramientas que CREAN y ACTUALIZAN paginas REALES de la Wiki con la identidad del PAT.'
            Write-Warn 'Solo rutas de wiki_policy.json; cada publicacion abre un dialogo de Windows: pulse Si solo si reconoce el cambio.'
            $confirmWikiWrite = Read-Host -Prompt 'Escriba HABILITAR-ESCRITURA-WIKI para confirmar (cualquier otro valor cancela)'
            if ($confirmWikiWrite -cne 'HABILITAR-ESCRITURA-WIKI') {
                throw 'Habilitacion de escritura en Wiki cancelada por el operador.'
            }
        }

        if ($EnableSqlMetadata) {
            Write-Warn 'Se expondran definiciones y metadatos de SQL Server de los servidores/bases/esquemas de sql_policy.json.'
            Write-Warn 'Con autenticacion integrada se usa SU identidad de Windows: el MCP rechaza identidades con permisos de escritura.'
            $confirmSql = Read-Host -Prompt 'Escriba HABILITAR-SQL para confirmar (cualquier otro valor cancela)'
            if ($confirmSql -cne 'HABILITAR-SQL') {
                throw 'Habilitacion de metadatos SQL cancelada por el operador.'
            }
        }

        # 3. Credenciales (no se muestran ni se persisten)
        $tunnelSecure = Read-SecretValue 'CONTROL_PLANE_API_KEY (tunel OpenAI)'
        $patSecure = Read-AzureDevOpsPat

        # 4-6. PAT solo en el entorno del proceso; validacion REST sin contenido del repositorio
        Set-ProcessSecret 'AZURE_DEVOPS_PAT' $patSecure
        Set-ReposScope
        Write-Info $(if ($EnableReposMultiProject) { 'Azure Repos: modo MULTIPROYECTO (repos_policy.json).' } else { 'Azure Repos: modo de un solo proyecto (por defecto).' })
        Write-Info 'Validando autenticacion con Azure DevOps (solo metadatos)...'
        & $PythonExe $ClientPy --check-auth
        if ($LASTEXITCODE -ne 0) {
            throw 'La validacion con Azure DevOps fallo. No se inicia el tunel.'
        }

        if ($EnableReadFile) {
            [Environment]::SetEnvironmentVariable($FlagVar, '1', 'Process')
            Write-Warn 'read_file HABILITADA para esta ejecucion.'
        } else {
            [Environment]::SetEnvironmentVariable($FlagVar, $null, 'Process')
            Write-Info 'read_file deshabilitada (por defecto).'
        }

        if ($EnableBoards) {
            if ((Test-BoardsAuth) -ne 0) {
                throw 'La validacion con Azure Boards fallo. No se inicia el tunel.'
            }
            [Environment]::SetEnvironmentVariable($BoardsFlag, '1', 'Process')
            Write-Warn 'Azure Boards (solo lectura) HABILITADO para esta ejecucion.'
        } else {
            [Environment]::SetEnvironmentVariable($BoardsFlag, $null, 'Process')
            Write-Info 'Azure Boards deshabilitado (por defecto).'
        }

        if ($EnableBoardsWrite) {
            if ((Test-BoardsWriteAuth) -ne 0) {
                throw 'La validacion del PAT de escritura o del aprobador local fallo. No se inicia el tunel.'
            }
            Write-Info 'Mostrando dialogo de prueba del aprobador local (no aprueba nada)...'
            & $PythonExe $BoardsWritePy --test-dialog | Out-Host
            if ($LASTEXITCODE -ne 0) {
                throw 'El dialogo de aprobacion local no esta disponible. No se habilita la escritura.'
            }
            [Environment]::SetEnvironmentVariable($BoardsWriteFlag, '1', 'Process')
            [Environment]::SetEnvironmentVariable($RealWritesFlag, '1', 'Process')
            Write-Warn 'Escritura en Azure Boards HABILITADA: dos etapas + aprobacion en dialogo local por operacion.'
        } else {
            [Environment]::SetEnvironmentVariable($BoardsWriteFlag, $null, 'Process')
            [Environment]::SetEnvironmentVariable($RealWritesFlag, $null, 'Process')
            Write-Info 'Escritura en Azure Boards deshabilitada (por defecto).'
        }

        Read-ModuleSecrets
        if ((Test-ModuleAuth) -ne 0) {
            throw 'La validacion de Pipelines, Sonar, Wiki, SQL o escrituras DevOps fallo. No se inicia el tunel.'
        }
        $moduleSwitches = @{ 'AZDO_ENABLE_PIPELINES' = $EnablePipelines; 'AZDO_ENABLE_PULL_REQUESTS' = $EnablePullRequests;
            'AZDO_ENABLE_SONAR' = $EnableSonar; 'AZDO_ENABLE_DEVOPS_WRITE' = $EnableDevOpsWrite }
        foreach ($name in $moduleSwitches.Keys) {
            [Environment]::SetEnvironmentVariable($name, $(if ($moduleSwitches[$name]) { '1' } else { $null }), 'Process')
            Write-Info "$name = $(if ($moduleSwitches[$name]) { 'habilitado' } else { 'deshabilitado' })"
        }
        [Environment]::SetEnvironmentVariable('AZDO_DEVOPS_REAL_WRITES', $null, 'Process')
        if ($EnableWikiWrite -and -not $EnableBoardsWrite) {
            Write-Info 'Mostrando dialogo de prueba del aprobador local (no aprueba nada)...'
            & $PythonExe $BoardsWritePy --test-dialog | Out-Host
            if ($LASTEXITCODE -ne 0) { throw 'El dialogo de aprobacion local no esta disponible. No se habilita la escritura en Wiki.' }
        }
        foreach ($pair in @(@('AZDO_ENABLE_WIKI', $EnableWiki), @('AZDO_ENABLE_WIKI_WRITE', $EnableWikiWrite),
                @('AZDO_WIKI_REAL_WRITES', $EnableWikiWrite), @('AZDO_ENABLE_SQL', $EnableSqlMetadata))) {
            [Environment]::SetEnvironmentVariable($pair[0], $(if ($pair[1]) { '1' } else { $null }), 'Process')
        }
        Write-Info "Wiki: lectura $(if ($EnableWiki -or $EnableWikiWrite) { 'habilitada' } else { 'deshabilitada' }); escritura $(if ($EnableWikiWrite) { 'HABILITADA (dialogo local por publicacion)' } else { 'deshabilitada' })."

        Set-ProcessSecret 'CONTROL_PLANE_API_KEY' $tunnelSecure

        # 7-8. Tunel en primer plano
        Write-Info "Iniciando tunnel-client con el perfil $ProfileName. Presione Ctrl+C para detener."
        & $TunnelClientPath run --profile $ProfileName
        $exitCode = $LASTEXITCODE
        Write-Info "tunnel-client finalizo (codigo $exitCode)."
    }
} catch {
    Write-Fail $_.Exception.Message
    $exitCode = 1
} finally {
    # 10. Limpieza (tambien se ejecuta con Ctrl+C)
    Clear-ProcessSecrets
    if ($null -ne $tunnelSecure) { $tunnelSecure.Dispose() }
    if ($null -ne $patSecure) { $patSecure.Dispose() }
    foreach ($secure in $extraSecrets.Values) { if ($null -ne $secure) { $secure.Dispose() } }
    $extraSecrets = @{}
    $tunnelSecure = $null
    $patSecure = $null
    [GC]::Collect()
    Write-Info 'Variables de entorno de credenciales eliminadas de la sesion.'
}

exit $exitCode
