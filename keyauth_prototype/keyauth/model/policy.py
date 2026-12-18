"""Политика работы подсистемы.

Политику выпускает и подписывает сервер; версии монотонны. Здесь — открытая
структура (подпись и шифрование выполняет слой хранения, keyauth.crypto).
Значения по умолчанию — ориентировочные для автономного тестирования; боевые
значения задаются администратором и проверяются на стенде (глава 3).

Шкала оценок (см. keyauth.scoring.decision): оценка s = 2^(-r) лежит в (0, 1],
где r — нормированное расстояние до шаблона (расстояние, делённое на
калибровочный квантиль расстояний легитимного пользователя). Порог 0,5
соответствует r = 1, то есть границе этого квантиля.

Политика приходит извне (подписанный артефакт, кэш), поэтому все поля
проверяются при создании объекта; при нарушении — ValueError.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields

from .method import METHOD_NAMES, Method
from .validation import is_int, require, require_int, require_real

SCHEMA_VERSION = 1


@dataclass(frozen=True)
class Policy:
    schema_version: int = SCHEMA_VERSION
    version: int = 1

    # --- Непрерывный режим ---
    window_keystrokes: int = 40        # размер окна по числу нажатий
    window_step: int = 10              # шаг скользящего окна
    training_window_count: int = 50    # окон для построения шаблона непрерывного режима
    continuous_threshold: float = 0.5  # порог оценки окна (голос окна)
    confidence_decay: float = 0.9      # коэффициент экспоненциального накопления уверенности
    confidence_block: float = 0.3      # падение уверенности ниже — блокировка станции
    continuous_method: str = Method.MANHATTAN_SCALED.value
    min_window_coverage: float = 0.3   # доля признаков шаблона, наблюдаемых в окне; ниже — окно не голосует

    # --- Проверка при входе (фиксированный пароль) ---
    n_reference_samples: int = 12      # эталонных вводов пароля при регистрации
    login_threshold: float = 0.5       # порог проверки ритма пароля
    max_ritm_failures: int = 3         # N неудачных проверок ритма при верном пароле -> блокировка УЗ
    login_method: str = Method.MANHATTAN_SCALED.value

    # --- Детектор атаки повтором ---
    replay_min_distance: float = 0.05  # нормированное расстояние ниже — неестественно точное совпадение
    replay_method: str = Method.MANHATTAN_SCALED.value  # метрика критерия повтора (не ocsvm)
    max_injected_per_window: int = 0   # программно внедрённых событий (LLKHF_INJECTED) в окне
    recent_vectors_count: int = 8      # K последних принятых векторов, хранимых для сравнения
    recent_vectors_min_distance: float = 0.15  # среднее по признакам |Δ|/mad ниже — повтор записи
    replay_min_coverage: float = 0.8   # проверять повтор только по окнам с таким покрытием
                                       # признаков: у окон с низким покрытием недостающие
                                       # признаки импутируются средним шаблона, и два разных
                                       # окна сближаются — детектор даёт ложный повтор

    # --- Адаптация шаблона (отбор векторов на станции, решение от 10.10.2026) ---
    # Станция отправляет серверу векторы признаков успешных проверок с оценкой
    # не ниже adaptation_min_score и только по сеансам без блокировок и
    # инцидентов повтора; сервер перепроверяет оценки сам.
    adaptation_enabled: bool = True
    adaptation_min_score: float = 0.6  # выше рабочих порогов: только уверенно принятые
    adaptation_batch_max: int = 50     # векторов в одном пакете адаптации

    # --- Поведение при недоступности сервера ---
    # По решению от 19.09.2026 закрытый отказ применяется только при испорченном кэше.
    fail_closed_on_corrupt_cache: bool = True

    # --- Квоты канала агент–служба ---
    quota_max_events_per_sec: int = 40     # превышение человеческой скорости -> инцидент
    quota_max_message_bytes: int = 64

    def __post_init__(self) -> None:
        require(is_int(self.schema_version) and self.schema_version == SCHEMA_VERSION,
                f"schema_version: поддерживается только {SCHEMA_VERSION}")
        require_int("version", self.version, 1)

        require_int("window_keystrokes", self.window_keystrokes, 2)
        require_int("window_step", self.window_step, 1)
        require_int("training_window_count", self.training_window_count, 2)
        require_real("continuous_threshold", self.continuous_threshold, 0.0, 1.0, low_inclusive=False)
        require_real("confidence_decay", self.confidence_decay, 0.0, 1.0, high_inclusive=False)
        require_real("confidence_block", self.confidence_block, 0.0, 1.0, high_inclusive=False)
        require(self.continuous_method in METHOD_NAMES, "continuous_method: неизвестный метод")
        require_real("min_window_coverage", self.min_window_coverage, 0.0, 1.0)
        require_real("replay_min_coverage", self.replay_min_coverage, 0.0, 1.0)

        require_int("n_reference_samples", self.n_reference_samples, 2)
        require_real("login_threshold", self.login_threshold, 0.0, 1.0, low_inclusive=False)
        require_int("max_ritm_failures", self.max_ritm_failures, 1)
        require(self.login_method in METHOD_NAMES, "login_method: неизвестный метод")

        require_real("replay_min_distance", self.replay_min_distance, 0.0, 1.0, high_inclusive=False)
        require(self.replay_method in METHOD_NAMES and self.replay_method != Method.OCSVM.value,
                "replay_method: ожидается метрика расстояния (не ocsvm)")
        require_int("max_injected_per_window", self.max_injected_per_window, 0)
        require_int("recent_vectors_count", self.recent_vectors_count, 0)
        require_real("recent_vectors_min_distance", self.recent_vectors_min_distance,
                     0.0, 10.0, low_inclusive=False)

        require(isinstance(self.adaptation_enabled, bool), "adaptation_enabled: ожидается bool")
        require_real("adaptation_min_score", self.adaptation_min_score, 0.0, 1.0,
                     low_inclusive=False)
        require(self.adaptation_min_score >= max(self.login_threshold, self.continuous_threshold),
                "adaptation_min_score: ожидается не ниже login_threshold и continuous_threshold")
        require_int("adaptation_batch_max", self.adaptation_batch_max, 1)

        require(isinstance(self.fail_closed_on_corrupt_cache, bool),
                "fail_closed_on_corrupt_cache: ожидается bool")
        require_int("quota_max_events_per_sec", self.quota_max_events_per_sec, 1)
        require_int("quota_max_message_bytes", self.quota_max_message_bytes, 1)

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        """Создаёт политику из словаря; лишние и ошибочные поля -> ValueError."""
        require(isinstance(d, dict), "policy: ожидается объект")
        known = {f.name for f in fields(cls)}
        unknown = set(d) - known
        require(not unknown, f"policy: неизвестные поля {sorted(unknown)}")
        return cls(**d)

    def to_dict(self) -> dict:
        return asdict(self)
