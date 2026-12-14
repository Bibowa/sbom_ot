<#
Update sbom_ot to a GitHub release (Windows + Docker Desktop), from the folder with docker-compose.yml and .env:
  1. find the release (the latest, or -Version vX.Y.Z); nothing to do if it is already running
  2. back up the database to backups\ (restorable from the app: Amministrazione > Backup)
  3. pull ghcr.io/bibowa/sbom_ot:<tag>, write it in .env (SBOM_OT_IMAGE) and recreate the app;
     migrations run at startup. If the app does not answer, the previous image comes back.
  powershell -ExecutionPolicy Bypass -File scripts\update.ps1 [-Version v1.2.0]
#>
param([string]$Version)
$ErrorActionPreference = 'Stop'

$repo = 'Bibowa/sbom_ot'
$imageBase = 'ghcr.io/bibowa/sbom_ot'
$root = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $root '.env'
Set-Location $root

function Fail([string]$msg) { Write-Host "ERRORE: $msg" -ForegroundColor Red; exit 1 }
function Invoke-Docker { & docker @args; if ($LASTEXITCODE) { Fail "docker $($args -join ' ') fallito" } }

# the image line of .env, rewritten in place (added if missing)
function Set-Image([string]$image) {
    $lines = @(Get-Content $envFile | Where-Object { $_ -notmatch '^\s*SBOM_OT_IMAGE=' }) + "SBOM_OT_IMAGE=$image"
    Set-Content $envFile $lines -Encoding ASCII
}

function Wait-App {
    foreach ($i in 1..90) {
        try { Invoke-WebRequest 'http://127.0.0.1:8000/' -UseBasicParsing -TimeoutSec 2 | Out-Null; return $true } catch { Start-Sleep -Seconds 1 }
    }
    return $false
}

if (-not (Test-Path $envFile)) { Fail '.env mancante (copia .env.example e imposta POSTGRES_PASSWORD)' }
if (-not $Version) {
    $Version = (Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest" -UseBasicParsing).tag_name
}
$target = "${imageBase}:$Version"
$current = (Get-Content $envFile | Where-Object { $_ -match '^\s*SBOM_OT_IMAGE=' } | Select-Object -Last 1) -replace '^\s*SBOM_OT_IMAGE=', ''
if ($current -eq $target -and (Wait-App)) { Write-Host "Già alla versione $Version."; exit 0 }
Write-Host "Aggiornamento a $Version (ora: $(if ($current) { $current } else { 'build locale' }))"

# 1. backup, written inside the db container and copied out (a PowerShell redirect would corrupt the binary file)
$backups = Join-Path $root 'backups'
New-Item -ItemType Directory -Force $backups | Out-Null
$name = "sbom_ot-$(Get-Date -Format 'yyyyMMdd-HHmm')-prima-di-$Version.dump"
Invoke-Docker compose exec -T db sh -c "pg_dump -U sbom_ot -Fc --no-owner --no-acl sbom_ot > /tmp/backup.dump"
Invoke-Docker compose cp db:/tmp/backup.dump (Join-Path $backups $name)
Write-Host "Backup: backups\$name"

# 2. new image, then recreate the app; back to the previous image if it does not come up
Invoke-Docker pull $target
Set-Image $target
Invoke-Docker compose up -d
if (Wait-App) { Write-Host "Aggiornato a ${Version}: http://127.0.0.1:8000" -ForegroundColor Green; exit 0 }

& docker compose logs --tail 40 app
if ($current) { Set-Image $current } else { Set-Image '' }
& docker compose up -d
Fail "la versione $Version non risponde: ripristinata l'immagine precedente. Se le migrazioni hanno già cambiato il database, ripristina backups\$name da Amministrazione > Backup."
