"""Общая настройка тестов: доступ к синтетике прототипа и временный набор KeyRecs.

``tests/synthetic.py`` прототипа используется для проверки загрузчика и расчёта
метрик на заранее известных случаях (требование задания). Путь к нему выводится
из установленного пакета keyauth.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

import keyauth

# Каталог tests прототипа (там лежит synthetic.py).
_PROTO_TESTS = Path(keyauth.__file__).resolve().parent.parent / "tests"
if _PROTO_TESTS.is_dir() and str(_PROTO_TESTS) not in sys.path:
    sys.path.insert(0, str(_PROTO_TESTS))


@pytest.fixture(scope="session")
def proto_synthetic():
    import synthetic  # из каталога tests прототипа
    return synthetic
