"""Скрипты экспериментов главы 3.

Каждый модуль предоставляет ``NAME`` и функцию ``run(cfg, dataset) -> dict``.
Регистр :data:`REGISTRY` сопоставляет имя эксперимента его функции запуска.
"""
from . import (exp2_login, exp3_classes_vs_codes, exp4_continuous, exp5_replay,
               exp6_guessing, exp7_performance)

REGISTRY = {
    m.NAME: m.run for m in (
        exp2_login, exp3_classes_vs_codes, exp4_continuous, exp5_replay,
        exp6_guessing, exp7_performance)
}

ORDER = [exp2_login.NAME, exp3_classes_vs_codes.NAME, exp4_continuous.NAME,
         exp5_replay.NAME, exp6_guessing.NAME, exp7_performance.NAME]

#: Эксперименты, которым нужен ввод фиксированного пароля (есть только в KeyRecs).
NEEDS_PASSWORD = frozenset({exp2_login.NAME, exp5_replay.NAME, exp6_guessing.NAME})

__all__ = ["REGISTRY", "ORDER", "NEEDS_PASSWORD"]
