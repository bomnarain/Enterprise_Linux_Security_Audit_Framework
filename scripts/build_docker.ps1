# Build Linux binary via Docker (from Windows/macOS)
# Requires Docker Desktop

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

Write-Host "==> Building sec_audit inside Linux container"
docker run --rm -v "${Root}:/src" -w /src python:3.11-slim-bookworm bash -c "apt-get update -qq && apt-get install -y -qq binutils && bash scripts/build_linux.sh"

if (Test-Path "dist/sec_audit") {
    Write-Host ""
    Write-Host "Build complete: dist/sec_audit"
} else {
    Write-Error "Build failed"
    exit 1
}
