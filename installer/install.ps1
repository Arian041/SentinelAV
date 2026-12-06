#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installe SentinelAV sur Windows (depuis le dossier source ou l'exe compilé).
.EXEMPLE
    .\installer\install.ps1                 # installe depuis le dossier courant
    .\installer\install.ps1 -ExePath "D:\Mistral\Antivirus\dist\SentinelAV.exe"
#>
param(
    [string]$ExePath = "",
    [string]$SourceDir = $PSScriptRoot + "\.."
)

$installDir = "$env:ProgramFiles\SentinelAV"
if (-not (Test-Path $installDir)) { New-Item -ItemType Directory -Path $installDir -Force | Out-Null }

if ($ExePath -and (Test-Path $ExePath)) {
    Copy-Item $ExePath "$installDir\SentinelAV.exe" -Force
    $target = "$installDir\SentinelAV.exe"
    Write-Host "[OK] Exécutable copié dans $installDir"
} else {
    # installation depuis les sources : copie du projet + lancement via pythonw
    Copy-Item "$SourceDir\sentinel" "$installDir\sentinel" -Recurse -Force
    Copy-Item "$SourceDir\signatures" "$installDir\signatures" -Recurse -Force
    Copy-Item "$SourceDir\sentinelav.pyw", "$SourceDir\sentinelav.py", "$SourceDir\SentinelAV.bat" "$installDir\" -Force
    $target = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    Write-Host "[OK] Sources copiées dans $installDir (lancement via pythonw)"
}

# raccourcis Bureau + Menu Démarrer
$wsh = New-Object -ComObject WScript.Shell
foreach ($sc in @("$env:USERPROFILE\Desktop\SentinelAV.lnk",
                 "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\SentinelAV.lnk")) {
    $s = $wsh.CreateShortcut($sc)
    if ($ExePath) { $s.TargetPath = "$installDir\SentinelAV.exe" }
    else { $s.TargetPath = "pythonw.exe"; $s.Arguments = "`"$installDir\sentinelav.pyw`"" }
    $s.WorkingDirectory = $installDir
    $s.IconLocation = "shell32.dll,195"
    $s.Save()
}
Write-Host "[OK] Raccourcis créés (Bureau + Menu Démarrer)"

# Tâche planifiée au logon : scan rapide au démarrage + moniteur temps réel
$action = New-ScheduledTaskAction -Execute "pythonw.exe" -Argument "`"$installDir\sentinelav.pyw`" --quick"
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName "SentinelAV-BootScan" -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
Write-Host "[OK] Scan rapide automatique au démarrage (tâche 'SentinelAV-BootScan')"
Write-Host ""
Write-Host "SentinelAV installé. Lancez-le depuis le Bureau ou le Menu Démarrer."
Write-Host "Désinstallation : .\installer\uninstall.ps1"
