#!/usr/bin/env bash
# Create offline deployment package: sec_audit + optional external dirs
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ ! -f "dist/sec_audit" ]]; then
    echo "Run scripts/build_linux.sh first" >&2
    exit 1
fi

PKG="dist/sec_audit-bundle"
rm -rf "$PKG"
mkdir -p "$PKG/rules" "$PKG/profiles" "$PKG/output" "$PKG/logs"

cp dist/sec_audit "$PKG/"
cp -r rules/* "$PKG/rules/" 2>/dev/null || true
cp -r profiles/* "$PKG/profiles/" 2>/dev/null || true

cat > "$PKG/README.txt" <<'EOF'
sec_audit — Offline Linux Security Audit (single binary)

Usage:
  chmod +x sec_audit
  sudo ./sec_audit --profile enterprise --output html json md

Add custom rules WITHOUT rebuilding:
  1. Place YAML rules in rules/common/  (applies to all OS)
     or rules/<os>/  (ubuntu, debian, rocky, rhel — OS override)
  2. Place profiles in profiles/
  3. Re-run sec_audit — external dirs override bundled defaults

Supported OS: Debian, Ubuntu, Rocky, RHEL, AlmaLinux
No Python. No install. No internet required.
EOF

ARCHIVE="dist/sec_audit-linux-amd64.tar.gz"
tar -czf "$ARCHIVE" -C dist sec_audit-bundle
echo "Package created: $ARCHIVE"
