"""Построение шаблона по векторам признаков (выполняется на сервере).

Служба станции передаёт серверу только векторы признаков: при регистрации
входа — позиционные векторы эталонных вводов пароля, для непрерывного режима —
агрегаты окон периода обучения. Сервер оценивает параметры всех методов,
калибрует шкалу оценок и выпускает шаблон (подпись — keyauth.crypto.artifacts).

Калибровка. Для каждого метода расстояния эталонных векторов до шаблона
считаются со скользящим контролем (leave-one-out): вектор i сравнивается
с шаблоном, построенным без него. Это даёт несмещённую оценку того, насколько
далеко от шаблона оказываются вводы самого пользователя. Окна непрерывного
режима перекрываются (шаг меньше размера окна), поэтому вместе с окном i из
обучения исключаются соседние окна, разделяющие с ним нажатия
(радиус ⌈размер/шаг⌉ − 1); иначе общие нажатия занижают расстояния. Калибровочное
расстояние d_ref — квантиль уровня calibration_quantile этих расстояний;
нормированное расстояние r = d / d_ref приводит все методы к общей шкале.

Векторы приходят со станции, то есть извне сервера, поэтому проверяются:
размерность, конечность, диапазон значений, имена признаков окна.
"""
from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass
from typing import Mapping, Sequence

import numpy as np

from ..features import fixed_text
from ..keyclasses import KeyClass
from ..model.method import Method
from ..model.policy import Policy
from ..model.template import Template
from .covariance import shrunk_precision
from .methods import ModelParams, raw_distances
from .ocsvm import fit_ocsvm

_CLASS_RE = "|".join(k.name for k in KeyClass)
_WINDOW_FEATURE_RE = re.compile(rf"^(H\.({_CLASS_RE})|(DD|UD)\.({_CLASS_RE})\.({_CLASS_RE}))$")
_ALL_METHODS = tuple(m.value for m in Method)


@dataclass(frozen=True)
class BuildConfig:
    """Параметры построения шаблона (конфигурация сервера).

    Значения сохраняются в шаблоне (build_params) для воспроизводимости
    экспериментов.
    """

    min_samples: int = 5                 # минимум векторов для оценки параметров
    min_scale_s: float = 0.001           # нижняя граница std и среднего абс. отклонения, с
    max_abs_value_s: float = 10.0        # допустимый модуль значения признака, с
    calibration_quantile: float = 0.95   # квантиль LOO-расстояний для d_ref
    cov_ridge: float = 1e-6              # добавка к диагонали ковариации (стандартизованной)
    ocsvm_nu: float = 0.1                # доля выбросов one-class SVM
    ocsvm_gamma: float | None = None     # None -> 1/p
    min_feature_presence: float = 0.5    # непрерывный режим: доля окон, где признак есть
    methods: tuple[str, ...] = _ALL_METHODS

    def __post_init__(self) -> None:
        if self.min_samples < 3:
            raise ValueError("min_samples: ожидается >= 3 (нужен скользящий контроль)")
        if not 0 < self.calibration_quantile <= 1:
            raise ValueError("calibration_quantile: ожидается (0, 1]")
        if not 0 < self.min_feature_presence <= 1:
            raise ValueError("min_feature_presence: ожидается (0, 1]")
        if not 0 < self.ocsvm_nu <= 1:
            raise ValueError("ocsvm_nu: ожидается (0, 1]")
        if self.min_scale_s <= 0 or self.max_abs_value_s <= 0 or self.cov_ridge < 0:
            raise ValueError("min_scale_s, max_abs_value_s > 0; cov_ridge >= 0")
        if self.ocsvm_gamma is not None and self.ocsvm_gamma <= 0:
            raise ValueError("ocsvm_gamma: ожидается > 0")
        unknown = set(self.methods) - set(_ALL_METHODS)
        if unknown or not self.methods:
            raise ValueError(f"methods: неизвестные или пустые {sorted(unknown)}")

    @classmethod
    def from_dict(cls, d: Mapping) -> "BuildConfig":
        data = dict(d)
        if "methods" in data:
            data["methods"] = tuple(data["methods"])
        return cls(**data)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["methods"] = list(self.methods)
        return d


def build_login_template(user_id: str, station_id: str,
                         vectors: Sequence[Sequence[float]], cfg: BuildConfig,
                         version: int = 1) -> Template:
    """Шаблон входа по позиционным векторам эталонных вводов пароля.

    Длина каждого вектора — 3L−2 для пароля длины L (fixed_text.feature_names).
    """
    x = _validate_matrix(vectors, cfg)
    p = x.shape[1]
    if (p + 2) % 3 != 0:
        raise ValueError(f"длина вектора {p} не соответствует 3L-2")
    order = fixed_text.feature_names((p + 2) // 3)
    return _build(user_id, station_id, "login", x, order, cfg, version, 0)


def select_window_features(windows: Sequence[Mapping[str, Sequence[float]]],
                           cfg: BuildConfig) -> list[str]:
    """Признаки, наблюдаемые не менее чем в min_feature_presence доле окон."""
    presence: dict[str, int] = {}
    for w in windows:
        for name in w:
            presence[name] = presence.get(name, 0) + 1
    need = cfg.min_feature_presence * len(windows)
    return sorted(name for name, k in presence.items() if k >= need)


def overlap_radius(policy: Policy) -> int:
    """Число соседних окон с каждой стороны, разделяющих нажатия с окном."""
    return math.ceil(policy.window_keystrokes / policy.window_step) - 1


def build_continuous_template(user_id: str, station_id: str,
                              windows: Sequence[Mapping[str, Sequence[float]]],
                              cfg: BuildConfig, policy: Policy,
                              version: int = 1) -> Template:
    """Шаблон непрерывного режима по агрегатам окон периода обучения.

    Каждое окно — словарь «имя признака -> (среднее, число наблюдений)»,
    как возвращает features.continuous.extract_window; окна идут в порядке
    следования, с размером и шагом из политики. Отсутствующие в окне признаки
    заполняются средним по окнам, где они есть (так же на станции они
    заполняются средним шаблона).
    """
    if len(windows) < cfg.min_samples:
        raise ValueError(f"нужно не менее {cfg.min_samples} окон")
    for w in windows:
        _validate_window(w, cfg)
    order = select_window_features(windows, cfg)
    if not order:
        raise ValueError("ни один признак не набрал требуемой доли окон")
    x = np.full((len(windows), len(order)), np.nan)
    for i, w in enumerate(windows):
        for j, name in enumerate(order):
            if name in w:
                x[i, j] = float(w[name][0])
    col_mean = np.nanmean(x, axis=0)
    x = np.where(np.isnan(x), col_mean, x)
    radius = overlap_radius(policy)
    if len(windows) - (2 * radius + 1) < cfg.min_samples - 1:
        raise ValueError("слишком мало окон для калибровки с учётом перекрытия")
    return _build(user_id, station_id, "continuous", x, order, cfg, version, radius)


def fit_params(x: np.ndarray, cfg: BuildConfig) -> ModelParams:
    """Оценивает параметры всех выбранных методов по векторам x (n × p)."""
    mean = x.mean(axis=0)
    std = np.maximum(x.std(axis=0, ddof=1), cfg.min_scale_s)
    mad = np.maximum(np.abs(x - mean).mean(axis=0), cfg.min_scale_s)
    precision = None
    if Method.MAHALANOBIS.value in cfg.methods:
        precision = shrunk_precision(x, mean, std, cfg.cov_ridge)
    ocsvm = None
    if Method.OCSVM.value in cfg.methods:
        ocsvm = fit_ocsvm((x - mean) / std, cfg.ocsvm_nu, cfg.ocsvm_gamma)
    return ModelParams(mean=mean, std=std, mad=mad, precision=precision, ocsvm=ocsvm)


def loo_distances(x: np.ndarray, cfg: BuildConfig, method: Method,
                  exclusion_radius: int = 0) -> np.ndarray:
    """Расстояния скользящего контроля: вектор i против шаблона, построенного
    без него и без exclusion_radius соседей с каждой стороны."""
    n = x.shape[0]
    out = np.empty(n)
    for i in range(n):
        lo, hi = max(0, i - exclusion_radius), min(n, i + exclusion_radius + 1)
        rest = np.delete(x, np.arange(lo, hi), axis=0)
        out[i] = raw_distances(fit_params(rest, cfg), x[i:i + 1], method)[0]
    return out


def calibrate(x: np.ndarray, cfg: BuildConfig, exclusion_radius: int = 0) -> dict:
    """Калибровочные расстояния d_ref по всем выбранным методам."""
    result = {}
    for name in cfg.methods:
        d = loo_distances(x, cfg, Method(name), exclusion_radius)
        d_ref = float(np.quantile(d, cfg.calibration_quantile))
        if not d_ref > 0:
            raise ValueError("эталонные векторы вырождены (нулевой разброс) — "
                             "регистрация отклоняется")
        result[name] = {
            "d_ref": d_ref,
            "d_min": float(d.min()),
            "quantile": cfg.calibration_quantile,
            "n": int(x.shape[0]),
            "exclusion_radius": int(exclusion_radius),
        }
    return result


def _build(user_id: str, station_id: str, mode: str, x: np.ndarray,
           order: list[str], cfg: BuildConfig, version: int,
           exclusion_radius: int) -> Template:
    params = fit_params(x, cfg)
    tmpl = Template(
        user_id=user_id,
        station_id=station_id,
        mode=mode,
        version=version,
        feature_order=list(order),
        feature_mean=params.mean.tolist(),
        feature_std=params.std.tolist(),
        feature_mad=params.mad.tolist(),
        precision=None if params.precision is None else params.precision.tolist(),
        ocsvm=params.ocsvm,
        calibration=calibrate(x, cfg, exclusion_radius),
        build_params=cfg.to_dict(),
    )
    tmpl.validate()
    return tmpl


def validate_vectors(vectors: Sequence[Sequence[float]], cfg: BuildConfig,
                     min_rows: int = 1) -> np.ndarray:
    """Проверка векторов признаков, пришедших со станции (размерность,
    конечность, диапазон); min_rows — минимальное число векторов."""
    return _validate_matrix(vectors, cfg, min_rows)


def validate_windows(windows: Sequence[Mapping[str, Sequence[float]]],
                     cfg: BuildConfig) -> None:
    """Проверка признаков окон непрерывного режима, пришедших со станции."""
    if not isinstance(windows, Sequence) or isinstance(windows, (str, bytes)):
        raise ValueError("окна: ожидается список")
    for w in windows:
        _validate_window(w, cfg)


def _validate_matrix(vectors: Sequence[Sequence[float]], cfg: BuildConfig,
                     min_rows: int | None = None) -> np.ndarray:
    try:
        x = np.asarray(vectors, dtype=float)
    except (TypeError, ValueError) as exc:
        raise ValueError("векторы признаков: ожидается матрица чисел одинаковой длины") from exc
    if x.ndim != 2 or x.shape[1] < 1:
        raise ValueError("векторы признаков: ожидается матрица n x p")
    need = cfg.min_samples if min_rows is None else min_rows
    if x.shape[0] < need:
        raise ValueError(f"нужно не менее {need} векторов")
    if not np.all(np.isfinite(x)) or np.any(np.abs(x) > cfg.max_abs_value_s):
        raise ValueError("векторы признаков: значения вне допустимого диапазона")
    return x


def _validate_window(w: Mapping[str, Sequence[float]], cfg: BuildConfig) -> None:
    if not isinstance(w, Mapping) or not w:
        raise ValueError("окно: ожидается непустой объект признаков")
    for name, value in w.items():
        if not isinstance(name, str) or not _WINDOW_FEATURE_RE.match(name):
            raise ValueError("окно: недопустимое имя признака")
        if not isinstance(value, (list, tuple)) or len(value) != 2:
            raise ValueError("окно: значение признака — пара (среднее, число наблюдений)")
        mean, count = value
        if not (isinstance(mean, (int, float)) and np.isfinite(mean)
                and abs(mean) <= cfg.max_abs_value_s):
            raise ValueError("окно: среднее вне допустимого диапазона")
        if not (isinstance(count, int) and not isinstance(count, bool) and count >= 1):
            raise ValueError("окно: число наблюдений — целое >= 1")
