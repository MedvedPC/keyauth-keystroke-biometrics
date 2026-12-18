"""Служба рабочей станции (SYSTEM) — платформонезависимое ядро.

Инкремент 3 (часть, не зависящая от ОС): приём потока от агента и контроль
квот (channel), нарезка окон (windowing), модуль непрерывного контроля
(monitor), модуль входа и повторной проверки (login), цепочка реакции
(reaction), кэш шаблонов/политик/недавних векторов (cache), журнал аудита
(audit) и координатор (station).

Инкремент 4 — связь с сервером: транспорт (transport), синхронизация и правило
доступности сервера (sync), исходящая очередь журнала аудита (outbox), период
обучения и буфер адаптации (training), регистрация (enrollment). Платформенные части (хук, часы, LogonUserW,
рабочий стол экрана проверки, DPAPI) — в keyauth.platform_ (Windows — рабочая
реализация, Linux — заглушка).
"""
from .audit import AuditEvent, AuditKind, AuditLog, InMemoryAuditLog
from .cache import ByteStore, DictByteStore, FileByteStore, StationCache
from .channel import AgentChannel, IncidentKind
from .enrollment import EnrollmentClient
from .login import FailClosedVerifier, FailOpenVerifier, LoginDecision, LoginVerifier
from .outbox import AuditOutbox
from .monitor import ContinuousMonitor
from .reaction import Reactor
from .station import StationService
from .sync import StartupMode, StartupResult, SyncManager
from .training import AdaptationBuffer, IncidentTap, TrainingCollector
from .transport import (
    HttpsTransport, JsonApiTransport, ServerRejected, ServerTransport, ServerUnavailable,
)
from .windowing import WindowSlicer

__all__ = [
    "AuditEvent", "AuditKind", "AuditLog", "InMemoryAuditLog",
    "ByteStore", "DictByteStore", "FileByteStore", "StationCache",
    "AgentChannel", "IncidentKind", "LoginDecision", "LoginVerifier",
    "ContinuousMonitor", "Reactor", "StationService", "WindowSlicer",
    "FailOpenVerifier", "FailClosedVerifier", "AuditOutbox", "EnrollmentClient",
    "StartupMode", "StartupResult", "SyncManager",
    "AdaptationBuffer", "IncidentTap", "TrainingCollector",
    "ServerTransport", "JsonApiTransport", "HttpsTransport", "ServerRejected",
    "ServerUnavailable",
]
