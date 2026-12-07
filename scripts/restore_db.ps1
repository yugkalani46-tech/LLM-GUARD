param(
    [Parameter(Mandatory=$true)]
    [string]$BackupFile,
    [string]$DatabaseUrl = $env:DATABASE_URL
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $BackupFile)) {
    Write-Error "Backup file not found: $BackupFile"
    exit 1
}
if (-not $DatabaseUrl) {
    Write-Error "DATABASE_URL is required."
    exit 1
}

$PgUri = $DatabaseUrl -replace "^postgresql\+psycopg://", "postgresql://"

$PgRestore = "pg_restore"
if (-not (Get-Command $PgRestore -ErrorAction SilentlyContinue)) {
    $PgRestore = "C:\Program Files\PostgreSQL\18\bin\pg_restore.exe"
}

& $PgRestore --clean --if-exists --no-owner --no-acl --dbname="$PgUri" "$BackupFile"
if ($LASTEXITCODE -ne 0) {
    Write-Error "pg_restore failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host "Database restored successfully from: $BackupFile"
