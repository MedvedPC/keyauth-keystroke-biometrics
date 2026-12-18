"""Методы сравнения вектора признаков с шаблоном.

Вынесены в пакет model (а не scoring), чтобы политика могла ссылаться на них
без циклического импорта: scoring зависит от model, но не наоборот.
"""
from __future__ import annotations

from enum import Enum


class Method(str, Enum):
    """Метод оценки расстояния до шаблона."""

    MANHATTAN_SCALED = "manhattan_scaled"   # масштабированное манхэттенское
    EUCLIDEAN = "euclidean"                 # евклидово
    MAHALANOBIS = "mahalanobis"             # Махаланобиса (ковариация со сжатием)
    OCSVM = "ocsvm"                         # одноклассовый SVM (ядро RBF)


METHOD_NAMES = frozenset(m.value for m in Method)
