# Registers LogLens to start hidden at every Windows logon (current user, no admin needed).
# Usage (PowerShell, in the folder containing loglens.exe):  .\install-startup.ps1
#        Remove with:                                          .\install-startup.ps1 -Remove
param([switch]$Remove)
$name = "LogLens"
if ($Remove) { Unregister-ScheduledTask -TaskName $name -Confirm:$false; Write-Host "Removed."; exit }
$exe = Join-Path $PSScriptRoot "loglens.exe"
if (-not (Test-Path $exe)) { Write-Error "loglens.exe not found next to this script."; exit 1 }
$action  = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-WindowStyle Hidden -Command `"Start-Process '$exe' -ArgumentList '--no-browser' -WindowStyle Hidden`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Description "LogLens local log viewer" -Force | Out-Null
Start-ScheduledTask -TaskName $name
Write-Host "Installed. LogLens now starts at logon: http://127.0.0.1:8787"
