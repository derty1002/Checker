# -*- mode: python ; coding: utf-8 -*-

# Build configuration for Checker.exe.
# This file intentionally changes only packaging: the application sources and
# detection behaviour are untouched.
a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=[('signatures', 'signatures')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    # Packaging-only exclusions.  None of these modules is reached by the
    # detector's runtime paths; LIEF is an optional cross-check disabled at
    # the call site (parse_pe(..., use_lief=False)).
    excludes=[
        'lief',
        'pygments',
        'markdown_it',
        'mdurl',
        'pydoc',
        'pydoc_data',
        'email',
        'http',
        'urllib',
        'xml',
        'pyexpat',
        'unittest',
        'doctest',
        'tarfile',
        'bz2',
        'lzma',
        'zstandard',
        '_bz2',
        '_lzma',
        '_zstd',
        '_pydecimal',
        'decimal',
        '_decimal',
        'ssl',
        '_ssl',
        '_uuid',
        '_wmi',
    ],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='Checker',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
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
