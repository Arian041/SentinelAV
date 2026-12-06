#Requires -RunAsAdministrator
$installDir = "$env:ProgramFiles\SentinelAV"
Remove-Item "$env:USERPROFILE\Desktop\SentinelAV.lnk" -ErrorAction SilentlyContinue
Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\SentinelAV.lnk" -ErrorAction SilentlyContinue
if (Test-Path $installDir) { Remove-Item $installDir -Recurse -Force }
Write-Host "[OK] SentinelAV désinstallé."
