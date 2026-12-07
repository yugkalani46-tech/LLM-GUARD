param(
    [string]$DatabaseUrl = $env:DATABASE_URL,
    [string]$OutputDir = ".\backups"
)

$ErrorActionPreference = "Stop"
if (-not $DatabaseUrl) {
    Write-Error "DATABASE_URL is required (e.g. postgresql://postgres:pass@localhost:5432/llm_guard)."
    exit 1
}

# Strip SQLAlchemy driver prefix (+psycopg) if present so pg_dump accepts the URI
$PgUri = $DatabaseUrl -replace "^postgresql\+psycopg://", "postgresql://"

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir | Out-Null
}

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$BackupFile = Join-Path $OutputDir "llm_guard_$Timestamp.dump"

$PgDump = "pg_dump"
if (-not (Get-Command $PgDump -ErrorAction SilentlyContinue)) {
    $PgDump = "C:\Program Files\PostgreSQL\18\bin\pg_dump.exe"
}

& $PgDump --format=custom --no-owner --no-acl --file="$BackupFile" "$PgUri"
if ($LASTEXITCODE -ne 0) {
    Write-Error "pg_dump failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host "Backup created successfully: $BackupFile"
