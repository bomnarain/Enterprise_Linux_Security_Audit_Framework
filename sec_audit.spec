# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec — builds single-file Linux binary: dist/sec_audit"""

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

block_cipher = None
project_root = Path(SPEC).parent

datas = [
    (str(project_root / "rules"), "rules"),
    (str(project_root / "profiles"), "profiles"),
    (str(project_root / "app" / "template"), "app/template"),
    (str(project_root / "config.yaml"), "."),
]

hiddenimports = collect_submodules("app.scanner") + collect_submodules("app.core") + collect_submodules("app.report")

a = Analysis(
    [str(project_root / "main.py")],
    pathex=[str(project_root)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="sec_audit",
    debug=False,
    bootloader_ignore_signals=False,
    strip=True,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
