"""Регистрация пользователя на станции (клиентская часть).

Регистрация — административная операция и требует доступности сервера.

Шаблон входа: экран проверки собирает n_reference_samples эталонных вводов
пароля (отметки времени нажатий и отпусканий по позициям); служба считает
позиционные векторы признаков (keyauth.features.fixed_text), отбрасывает
дефектные вводы и передаёт серверу только векторы. Сервер строит, подписывает
и возвращает шаблон; станция проверяет подпись, привязку и версию и помещает
его в кэш. Пароль и тайминги ввода не покидают службу.

Шаблон непрерывного режима: после периода обучения (TrainingCollector)
серверу передаются агрегаты окон.

Повторная регистрация (смена пароля Windows) возможна только после
подтверждения администратором: станция создаёт запрос, администратор
подтверждает его в панели, после чего сервер принимает регистрацию и выдаёт
следующую по номеру версию шаблона.
"""
from __future__ import annotations

from ..config import FeatureConfig
from ..features import fixed_text
from ..model.template import Template
from .audit import AuditKind, AuditLog
from .cache import StationCache
from .training import TrainingCollector
from .transport import ServerTransport

REENROLL_RECORD = "reenrollment_request"


class EnrollmentClient:
    def __init__(self, cache: StationCache, transport: ServerTransport, audit: AuditLog,
                 sid: str, feature_cfg: FeatureConfig) -> None:
        self._cache = cache
        self._transport = transport
        self._audit = audit
        self._sid = sid
        self._cfg = feature_cfg

    def login_vectors(self, samples: list[list[tuple[float, float]]],
                      required: int) -> list[list[float]]:
        """Позиционные векторы эталонных вводов; дефектные отбрасываются.

        ValueError, если годных вводов меньше required или длины вводов
        различаются (экран регистрации должен запросить дополнительные вводы).
        """
        vectors = []
        for key_times in samples:
            vec = fixed_text.extract_repetition(key_times, self._cfg)
            if vec is not None:
                vectors.append([float(v) for v in vec])
        if len(vectors) < required:
            raise ValueError(f"годных эталонных вводов {len(vectors)} из {required}")
        if len({len(v) for v in vectors}) != 1:
            raise ValueError("эталонные вводы разной длины")
        return vectors

    def enroll_login(self, samples: list[list[tuple[float, float]]]) -> Template:
        """Регистрация шаблона входа по эталонным вводам пароля."""
        policy = self._cache.load_policy()
        if policy is None:
            raise ValueError("нет политики — требуется синхронизация с сервером")
        vectors = self.login_vectors(samples, policy.n_reference_samples)
        blob = self._transport.enroll_login(self._sid, vectors)
        template = self._cache.save_template(blob, "login")
        self._audit.emit(AuditKind.ENROLLMENT_SENT, sid=self._sid, mode="login",
                         version=template.version)
        self._cache.delete_data(REENROLL_RECORD)
        return template

    def enroll_continuous(self, collector: TrainingCollector) -> Template:
        """Регистрация шаблона непрерывного режима по окнам периода обучения."""
        if not collector.complete:
            raise ValueError("период обучения не завершён")
        blob = self._transport.enroll_continuous(self._sid, collector.windows())
        template = self._cache.save_template(blob, "continuous")
        self._audit.emit(AuditKind.ENROLLMENT_SENT, sid=self._sid, mode="continuous",
                         version=template.version)
        collector.clear()
        return template

    def request_reenrollment(self, mode: str = "login") -> int:
        """Запрос повторной регистрации (подтверждает администратор)."""
        request_id = self._transport.request_reenrollment(self._sid, mode)
        self._cache.save_data(REENROLL_RECORD, {"id": request_id, "mode": mode})
        return request_id

    def reenrollment_status(self) -> str | None:
        """Статус сохранённого запроса; None, если запроса нет."""
        data = self._cache.load_data(REENROLL_RECORD)
        if not isinstance(data, dict) or not isinstance(data.get("id"), int):
            return None
        return self._transport.reenrollment_status(self._sid, data["id"])
