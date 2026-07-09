#!/usr/bin/env bash
# Build single-file Linux binary (sec_audit) — no Python required on target server.
# Run on Linux: bash scripts/build_linux.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Installing build dependencies"
python3 -m pip install --upgrade pip -q
python3 -m pip install -r requirements.txt -r requirements-build.txt -q

echo "==> Building one-file binary with PyInstaller"
python3 -m PyInstaller sec_audit.spec --noconfirm --clean

BINARY="dist/sec_audit"
if [[ ! -f "$BINARY" ]]; then
    echo "ERROR: Build failed — $BINARY not found" >&2
    exit 1
fi

chmod +x "$BINARY"
SIZE=$(du -h "$BINARY" | cut -f1)
echo ""
echo "Build complete: $BINARY ($SIZE)"
echo ""
echo "Deploy to target server (no Python / no internet needed):"
echo "  scp dist/sec_audit user@server:/opt/sec_audit/"
echo "  ssh user@server 'sudo /opt/sec_audit/sec_audit --profile webserver'"
echo ""
echo "Optional — add custom rules without rebuilding:"
echo "  /opt/sec_audit/rules/common/custom_rule.yaml   (all OS)"
echo "  /opt/sec_audit/rules/<os>/custom_rule.yaml      (OS override)"
echo "  /opt/sec_audit/profiles/custom.yml"
