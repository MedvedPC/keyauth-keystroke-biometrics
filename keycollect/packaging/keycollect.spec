# -*- mode: python ; coding: utf-8 -*-
# Сборка программы участника в каталог dist/keycollect (onedir: меньше ложных срабатываний
# антивирусов, чем onefile). Запуск: pyinstaller --noconfirm --clean packaging/keycollect.spec
# Сторона экспериментатора (keycollect.lab), keyauth и numpy в сборку не входят.
from pathlib import Path

ROOT = Path(SPECPATH).parent
RES = ROOT / "keycollect" / "resources"

a = Analysis(
    [str(ROOT / "packaging" / "run_keycollect.py")],
    pathex=[str(ROOT)],
    datas=[(str(RES / "texts.json"), "keycollect/resources"),
           (str(RES / "consent_ru.md"), "keycollect/resources")],
    hiddenimports=[
        "keycollect.platform_.windows.capture",
        "keycollect.platform_.windows.clock",
        "keycollect.platform_.windows.dpapi",
        "keycollect.platform_.windows.layout",
        "keycollect.platform_.tkcapture",
        "keycollect.selftest",
    ],
    excludes=["keycollect.lab", "keyauth", "numpy", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="keycollect",
          console=False, upx=False, debug=False)
coll = COLLECT(exe, a.binaries, a.datas, upx=False, name="keycollect")
