"""Правила Semgrep проекта срабатывают на нарушениях (если semgrep установлен)."""
import json
import shutil
import subprocess  # nosec B404 — запуск сканера в тесте
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / ".semgrep" / "keycollect-privacy.yml"

BAD_MODULE = '''
import logging, os, ctypes
LOG = logging.getLogger("x")
def f(ev, text, vk_code, user32):
    LOG.info("событие %s", ev)
    print("набрано", text)
    user32.SetWindowsHookExW(13, None, None, 0)
    open("dump.txt", "w")
    raise ValueError("код клавиши", vk_code)
'''
BAD_EXPORT = '''
from keycollect.events import CharEvent
def g(it):
    return it.scan
'''


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep не установлен")
def test_rules_fire(tmp_path):
    pkg = tmp_path / "keycollect"
    (pkg / "lab").mkdir(parents=True)
    (pkg / "bad.py").write_text(BAD_MODULE, encoding="utf-8")
    (pkg / "lab" / "export_keyauth.py").write_text(BAD_EXPORT, encoding="utf-8")
    (pkg / "records.py").write_text('open("ok.kcr", "ab")\n', encoding="utf-8")
    out = subprocess.run(  # nosec B603 B607 — фиксированные аргументы
        ["semgrep", "scan", "--config", str(RULES), "--metrics=off", "--json",
         "--disable-version-check", "keycollect"],
        cwd=tmp_path, capture_output=True, text=True, timeout=300, check=False)
    found = json.loads(out.stdout)["results"]
    ids = {r["check_id"].split(".")[-1] for r in found}
    assert ids == {"keycollect-no-keystroke-logging", "keycollect-no-keystroke-in-exception",
                   "keycollect-no-global-capture", "keycollect-raw-write-only-in-store",
                   "keycollect-export-a-no-text"}
    # модулю хранения запись разрешена
    assert not any(r["path"].endswith("records.py") for r in found)
