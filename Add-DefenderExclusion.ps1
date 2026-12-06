#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Exclut le projet SentinelAV de Windows Defender (anti-blocage des fichiers du projet).
.DESCRIPTION
    Ajoute une exclusion de CHEMIN (le dossier du projet, qui contient des fichiers de
    test ressemblant à des malwares : EICAR, faux trojan...) et de PROCESSUS (python.exe /
    pythonw.exe) pour que Defender n'intercepte plus les lectures/écritures de SentinelAV.
    Scope volontairement étroit : AUCUN disque entier n'est exclu.
.EXAMPLE
    Right-clic -> "Exécuter avec PowerShell" en administrateur
    .
Add-DefenderExclusion.ps1            # ajoute les exclusions
    .
Add-DefenderExclusion.ps1 -Remove    # les retire (retour à la protection normale)
#>
param([switch]$Remove)

$projectPath = $PSScriptRoot
$pythonExe   = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
$pythonwExe  = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source

if ($Remove) {
    Remove-MpPreference -ExclusionPath $projectPath -ErrorAction SilentlyContinue
    if ($pythonExe)  { Remove-MpPreference -ExclusionProcess $pythonExe  -ErrorAction SilentlyContinue }
    if ($pythonwExe) { Remove-MpPreference -ExclusionProcess $pythonwExe -ErrorAction SilentlyContinue }
    Write-Host "[OK] Exclusions Defender retirées pour : $projectPath" -ForegroundColor Green
    exit 0
}

Add-MpPreference -ExclusionPath $projectPath
if ($pythonExe)  { Add-MpPreference -ExclusionProcess $pythonExe }
if ($pythonwExe) { Add-MpPreference -ExclusionProcess $pythonwExe }

Write-Host "[OK] Exclusions Defender ajoutées :" -ForegroundColor Green
Write-Host "     - chemin   : $projectPath"
if ($pythonExe)  { Write-Host "     - processus: $pythonExe" }
if ($pythonwExe) { Write-Host "     - processus: $pythonwExe" }
Write-Host ""
Write-Host "Pour annuler : .\Add-DefenderExclusion.ps1 -Remove"
