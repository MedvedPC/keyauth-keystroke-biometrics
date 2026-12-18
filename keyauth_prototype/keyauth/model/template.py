"""Эталон пользователя (шаблон).

Открытая структура: параметры метрик расстояния, одноклассового
классификатора и калибровки шкалы оценок. Шаблон строит сервер
(keyauth.scoring.build) по векторам признаков от службы станции; подпись
сервера (Ed25519) и шифрование кэша (AES-256-GCM) применяет слой хранения
(keyauth.crypto.artifacts).

Состав параметров по методам:
- feature_mean — центр шаблона (все методы);
- feature_mad — среднее абсолютное отклонение (масштабированное манхэттенское);
- feature_std — стандартное отклонение (стандартизация для Махаланобиса и SVM);
- precision — обратная ковариационная матрица в исходных единицах
  (Махаланобис; ковариация оценена со сжатием Ледуа–Вольфа);
- ocsvm — опорные векторы (в стандартизованных единицах), двойственные
  коэффициенты и параметр ядра RBF;
- calibration — по каждому методу калибровочное расстояние d_ref
  (квантиль расстояний легитимного пользователя при скользящем контроле).

Идентификаторы: user_id — SID учётной записи Windows, station_id — имя станции
(CN её сертификата), см. keyauth.model.ids.

Замечание о приватности: шаблон не содержит кодов клавиш и текста. Параметры
метрик — агрегаты; опорные векторы one-class SVM — отдельные векторы
таймингов эталонных вводов (без кодов клавиш), хранятся только зашифрованными.

Шаблон приходит извне (подписанный артефакт, кэш), поэтому from_dict
проверяет структуру и значения; при нарушении — ValueError.
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field, fields
from typing import Optional

import numpy as np

from .ids import require_sid, require_station_id
from .method import METHOD_NAMES, Method
from .validation import is_int, is_real, require

SCHEMA_VERSION = 1
MODES = frozenset({"login", "continuous"})
_OCSVM_KEYS = frozenset({"gamma", "nu", "offset", "support_vectors", "dual_coef"})


@dataclass
class Template:
    user_id: str                        # SID учётной записи Windows
    station_id: str                     # идентификатор станции (CN сертификата)
    mode: str                           # "login" | "continuous"
    version: int = 1
    schema_version: int = SCHEMA_VERSION

    feature_order: list[str] = field(default_factory=list)
    feature_mean: list[float] = field(default_factory=list)
    feature_std: list[float] = field(default_factory=list)
    feature_mad: list[float] = field(default_factory=list)
    precision: Optional[list[list[float]]] = None   # обратная ковариация для Махаланобиса
    ocsvm: Optional[dict] = None                     # параметры one-class SVM (без pickle)
    calibration: dict = field(default_factory=dict)  # метод -> {"d_ref", "quantile", "n"}
    build_params: dict = field(default_factory=dict) # параметры построения (воспроизводимость)

    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Template":
        """Создаёт шаблон из словаря с полной проверкой структуры."""
        require(isinstance(d, dict), "template: ожидается объект")
        known = {f.name for f in fields(cls)}
        unknown = set(d) - known
        require(not unknown, f"template: неизвестные поля {sorted(unknown)}")
        try:
            tmpl = cls(**d)
        except TypeError as exc:   # отсутствуют обязательные поля
            raise ValueError(f"template: {exc}") from exc
        tmpl.validate()
        return tmpl

    def available_methods(self) -> set[Method]:
        """Методы, для которых в шаблоне есть параметры и калибровка."""
        result = {Method.MANHATTAN_SCALED, Method.EUCLIDEAN}
        if self.precision is not None:
            result.add(Method.MAHALANOBIS)
        if self.ocsvm is not None:
            result.add(Method.OCSVM)
        return {m for m in result if m.value in self.calibration}

    def validate(self) -> None:
        """Проверяет согласованность и конечность всех параметров."""
        require_sid("user_id", self.user_id)
        require_station_id("station_id", self.station_id)
        require(self.mode in MODES, "mode: ожидается login или continuous")
        require(is_int(self.version) and self.version >= 1, "version: ожидается целое >= 1")
        require(is_int(self.schema_version) and self.schema_version == SCHEMA_VERSION,
                f"schema_version: поддерживается только {SCHEMA_VERSION}")
        require(is_real(self.created_at), "created_at: ожидается число")

        p = len(self.feature_order)
        require(p >= 1, "feature_order: пустой")
        require(all(isinstance(n, str) and n for n in self.feature_order),
                "feature_order: ожидаются непустые строки")
        require(len(set(self.feature_order)) == p, "feature_order: повторяющиеся имена")
        for name in ("feature_mean", "feature_std", "feature_mad"):
            arr = _as_vector(getattr(self, name), p, name)
            if name != "feature_mean":
                require(bool(np.all(arr > 0)), f"{name}: ожидаются положительные значения")

        if self.precision is not None:
            prec = _as_finite_array(self.precision, "precision")
            require(prec.shape == (p, p), "precision: ожидается матрица p x p")
            require(bool(np.allclose(prec, prec.T, rtol=1e-6, atol=1e-9)),
                    "precision: матрица не симметрична")

        if self.ocsvm is not None:
            _validate_ocsvm(self.ocsvm, p)

        require(isinstance(self.calibration, dict) and self.calibration,
                "calibration: ожидается непустой объект")
        for method, entry in self.calibration.items():
            require(method in METHOD_NAMES, f"calibration: неизвестный метод {method!r}")
            require(isinstance(entry, dict) and is_real(entry.get("d_ref"))
                    and entry["d_ref"] > 0, f"calibration[{method}]: d_ref > 0 обязателен")
        if Method.MAHALANOBIS.value in self.calibration:
            require(self.precision is not None, "calibration: Махаланобис без precision")
        if Method.OCSVM.value in self.calibration:
            require(self.ocsvm is not None, "calibration: ocsvm без параметров модели")
        require(isinstance(self.build_params, dict), "build_params: ожидается объект")


def _as_finite_array(value: object, name: str) -> np.ndarray:
    try:
        arr = np.asarray(value, dtype=float)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name}: ожидаются числа") from exc
    require(bool(np.all(np.isfinite(arr))), f"{name}: ожидаются конечные числа")
    return arr


def _as_vector(value: object, length: int, name: str) -> np.ndarray:
    arr = _as_finite_array(value, name)
    require(arr.shape == (length,), f"{name}: ожидается вектор длины {length}")
    return arr


def _validate_ocsvm(model: object, p: int) -> None:
    require(isinstance(model, dict) and set(model) == _OCSVM_KEYS,
            f"ocsvm: ожидаются ключи {sorted(_OCSVM_KEYS)}")
    require(is_real(model["gamma"]) and model["gamma"] > 0, "ocsvm.gamma: ожидается > 0")
    require(is_real(model["nu"]) and 0 < model["nu"] <= 1, "ocsvm.nu: ожидается (0, 1]")
    require(is_real(model["offset"]), "ocsvm.offset: ожидается число")
    sv = _as_finite_array(model["support_vectors"], "ocsvm.support_vectors")
    require(sv.ndim == 2 and sv.shape[1] == p and sv.shape[0] >= 1,
            "ocsvm.support_vectors: ожидается матрица k x p")
    alpha = _as_vector(model["dual_coef"], sv.shape[0], "ocsvm.dual_coef")
    require(bool(np.all(alpha >= 0)) and float(alpha.sum()) > 0,
            "ocsvm.dual_coef: ожидаются неотрицательные коэффициенты с положительной суммой")
