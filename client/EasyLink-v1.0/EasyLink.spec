# -*- mode: python ; coding: utf-8 -*-

# pystray 的 Windows 后端是运行时动态选择的，PyInstaller 没有对应 hook，
# 必须显式列出隐藏导入，否则打出来的 exe 托盘图标会直接失效。
a = Analysis(
    ['client.py'],
    pathex=['.'],
    binaries=[],
    datas=[
        ('payload/easylink.ico', '.'),
        # defaults.json 是随包基线配置：必须打进 exe，
        # 否则 load_conf() 读不到基线，高级设置里的默认值全空。
        ('payload/defaults.json', '.'),
    ],
    hiddenimports=[
        'icons',
        'pystray',
        'pystray._base',
        'pystray._win32',
        'pystray._util',
        'pystray._util.win32',
        'PIL.Image',
        'PIL.ImageDraw',
        'six',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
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
    name='EasyLink',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    icon='payload/easylink.ico',
    version='version_info.txt',
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,
)
