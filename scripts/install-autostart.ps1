#Requires -Version 5.1
<#
.SYNOPSIS
    Inicio automatico del MCP Control Center al iniciar sesion en Windows (Programador de tareas).

.DESCRIPTION
    Sin -Register solo muestra la configuracion completa de la tarea (no cambia nada).
    Con -Register crea la tarea para el usuario actual: sin privilegios elevados, solo con la sesion
    iniciada (necesario para el dialogo local de aprobacion) y sin cambiar la politica de ejecucion.
    No guarda credenciales: el Control Center las lee del Administrador de credenciales de Windows.
#>
[CmdletBinding()]
param(
    [switch]$Register,
    [int]$DelaySeconds = 45
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$TaskName = 'MCP-LOCAL-AZUREBG Control Center'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PythonW = Join-Path $ProjectRoot '.venv\Scripts\pythonw.exe'
$Arguments = '-m control_center serve --autostart'
$User = "$env:USERDOMAIN\$env:USERNAME"

if (-not (Test-Path -LiteralPath $PythonW -PathType Leaf)) { throw "No se encontro $PythonW" }
if (-not (Test-Path -LiteralPath (Join-Path $ProjectRoot 'control_center\__main__.py') -PathType Leaf)) {
    throw 'No se encontro control_center\__main__.py'
}

$preview = [ordered]@{
    'Nombre'                  = $TaskName
    'Usuario'                 = $User
    'Desencadenador'          = "Al iniciar sesion de $User (retraso $DelaySeconds s)"
    'Programa'                = $PythonW
    'Argumentos'              = $Arguments
    'Iniciar en'              = $ProjectRoot
    'Tipo de inicio de sesion' = 'Interactive (solo si el usuario inicio sesion; sin guardar contrasena)'
    'Nivel de ejecucion'      = 'Limited (sin privilegios de administrador)'
    'Instancias multiples'    = 'IgnoreNew (no duplica; ademas el Control Center usa mutex y puerto unico)'
    'Limite de ejecucion'     = 'Sin limite'
    'Reintentos si falla'     = '3, cada 1 minuto'
    'Baterias'                = 'Inicia y continua con bateria'
    'Politica de PowerShell'  = 'No se modifica'
}
Write-Host 'Configuracion de la tarea programada:' -ForegroundColor Cyan
$preview.GetEnumerator() | ForEach-Object { Write-Host ('  {0,-26} {1}' -f $_.Key, $_.Value) }

if (-not $Register) {
    Write-Host ''
    Write-Host 'Vista previa unicamente: no se registro nada. Para crear la tarea ejecute:' -ForegroundColor Yellow
    Write-Host '  .\scripts\install-autostart.ps1 -Register'
    exit 0
}

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    throw "La tarea '$TaskName' ya existe. Use scripts\uninstall-autostart.ps1 antes de registrarla de nuevo."
}
$action = New-ScheduledTaskAction -Execute $PythonW -Argument $Arguments -WorkingDirectory $ProjectRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $User
$trigger.Delay = 'PT{0}S' -f $DelaySeconds
$principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description 'Inicia el MCP Control Center (127.0.0.1) de MCP-LOCAL-AZUREBG al iniciar sesion.' | Out-Null
Write-Host "Tarea '$TaskName' registrada." -ForegroundColor Green
Write-Host 'Para probarla sin cerrar sesion: Start-ScheduledTask -TaskName ''MCP-LOCAL-AZUREBG Control Center'''
