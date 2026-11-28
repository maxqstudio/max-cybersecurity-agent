<#
.SYNOPSIS
  Registers the MAX Security Agent as a per-user Scheduled Task (Windows).
.EXAMPLE
  powershell -File packaging\install-windows-task.ps1 -Config "$env:APPDATA\maxsec\config.json"
  Unregister-ScheduledTask -TaskName MaxSecAgent   # to remove
#>
param(
  [Parameter(Mandatory = $true)][string]$Config,
  [string]$Maxsec = (Get-Command maxsec -ErrorAction Stop).Source
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path $Config)) { throw "Config not found: $Config" }
$action   = New-ScheduledTaskAction -Execute $Maxsec -Argument "--config `"$Config`" daemon"
$trigger  = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
            -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
# Runs as the current user with limited privileges (no "Run with highest privileges").
Register-ScheduledTask -TaskName "MaxSecAgent" -Action $action -Trigger $trigger -Settings $settings `
  -Description "MAX Security Agent (read-only defensive monitoring)" -Force | Out-Null
Start-ScheduledTask -TaskName "MaxSecAgent"
Write-Host "MaxSecAgent registered and started."
