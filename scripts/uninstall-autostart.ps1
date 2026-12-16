#Requires -Version 5.1
<#
.SYNOPSIS
    Desactiva (-Disable) o elimina la tarea de inicio automatico del MCP Control Center.
    No detiene procesos en ejecucion ni borra credenciales ni configuracion.
#>
[CmdletBinding()]
param([switch]$Disable)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$TaskName = 'MCP-LOCAL-AZUREBG Control Center'

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) { Write-Host "La tarea '$TaskName' no existe."; exit 0 }
if ($Disable) {
    Disable-ScheduledTask -TaskName $TaskName | Out-Null
    Write-Host "Tarea '$TaskName' desactivada (Enable-ScheduledTask -TaskName '$TaskName' la reactiva)."
} else {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Tarea '$TaskName' eliminada."
}
