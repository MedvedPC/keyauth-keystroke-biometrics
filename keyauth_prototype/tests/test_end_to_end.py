"""Сквозной сценарий станция ↔ сервер на синтетических данных: регистрация
входа, работа службы по кэшу, период обучения и шаблон непрерывного режима,
адаптация после чистого сеанса, передача журнала, повторная регистрация
после смены пароля, отсутствие кодов клавиш и текста на сервере."""
import json

import numpy as np

from server_helpers import (
    SID_A, TestClientTransport, make_ctx, provision, station_cache, station_client,
    station_config,
)
from synthetic import (
    frames_from_events, login_key_times, login_user, typing_events, typing_user,
)

from keyauth.platform_.fakes import FakeClock, FakeSessionController
from keyauth.service import (
    AuditOutbox, DictByteStore, EnrollmentClient, InMemoryAuditLog, LoginDecision,
    StartupMode, StationService, SyncManager,
)


class Station:
    """Сборка станции так, как её собирает цикл службы."""

    def __init__(self, ctx, seed=60):
        self.rng = np.random.default_rng(seed)
        self.config = station_config()
        self.store = DictByteStore()
        self.local = InMemoryAuditLog()
        self.transport = TestClientTransport(station_client(ctx), "ws1")
        bootstrap = station_cache(ctx, store=self.store, audit=self.local)
        self.outbox = AuditOutbox(bootstrap, self.config.server.outbox_max_events, self.local)
        self.cache = station_cache(ctx, store=self.store, audit=self.outbox)
        self.sync = SyncManager(self.cache, self.transport, self.outbox, SID_A, self.config)
        self.enroll = EnrollmentClient(self.cache, self.transport, self.outbox, SID_A,
                                       self.config.feature)
        self.session = FakeSessionController({"alice": "pw"}, {"alice": SID_A})
        self.clock = FakeClock()
        self.login_profile = login_user(self.rng)
        self.typing_profile = typing_user(self.rng)

    def service(self):
        return StationService(config=self.config, cache=self.cache, clock=self.clock,
                              session=self.session, audit=self.outbox, user_id=SID_A,
                              station_id="ws1")

    def samples(self, n=12, profile=None):
        return [login_key_times(self.rng, profile or self.login_profile) for _ in range(n)]

    def type(self, svc, n_keys, profile=None):
        events = typing_events(self.rng, profile or self.typing_profile, n_keys)
        svc.on_agent_frames(frames_from_events(events, self.clock.frequency()))


def test_full_cycle():
    ctx = make_ctx()
    provision(ctx)
    st = Station(ctx)

    # 1. Новая станция: политика есть, шаблона нет -> регистрация.
    assert st.sync.startup().mode is StartupMode.NOT_ENROLLED
    template = st.enroll.enroll_login(st.samples())
    assert template.version == 1

    # 2. Служба работает по кэшу; сервер недоступен — вход не страдает.
    st.transport.down = True
    assert st.sync.startup().mode is StartupMode.NORMAL
    svc = st.service()
    assert not svc.continuous_active and svc.training is not None
    decisions = [svc.submit_verification("alice", "pw", login_key_times(st.rng, st.login_profile))
                 for _ in range(6)]
    assert LoginDecision.ACCEPT in decisions

    # 3. Период обучения: свободный набор копится, затем шаблон непрерывного режима.
    st.type(svc, 700)
    assert svc.training.complete
    svc.end_session()
    st.transport.down = False
    cont = st.enroll.enroll_continuous(svc.training)
    assert cont.version == 1
    svc = st.service()
    assert svc.continuous_active
    st.type(svc, 400)
    assert not svc.blocked

    # 4. Чистый сеанс -> адаптация; журнал уходит на сервер.
    for _ in range(15):
        svc.submit_verification("alice", "pw", login_key_times(st.rng, st.login_profile))
    svc.end_session()
    results = st.sync.send_adaptation(svc.adaptation)
    assert results and all("rejected_status" not in r for r in results.values())
    sent = st.sync.flush_outbox(st.outbox)
    assert sent > 0 and st.outbox.size == 0
    station_events = ctx.audit.query({"source": "station"}, limit=500)
    kinds = {e["kind"] for e in station_events}
    assert {"login_success", "enrollment_sent", "training_complete"} <= kinds
    assert any(e["sid"] == SID_A for e in station_events)
    assert ctx.audit.verify_chain().ok

    # 5. Обновлённый шаблон приходит на станцию при синхронизации.
    if any(r.get("new_version") for r in results.values()):
        assert st.sync.refresh() is True


def test_impostor_session_is_not_used_for_adaptation():
    ctx = make_ctx()
    provision(ctx)
    st = Station(ctx, seed=61)
    st.sync.startup()
    st.enroll.enroll_login(st.samples())
    svc = st.service()
    st.type(svc, 700)
    svc.end_session()
    st.enroll.enroll_continuous(svc.training)
    svc = st.service()
    for _ in range(10):
        svc.submit_verification("alice", "pw", login_key_times(st.rng, st.login_profile))
    st.type(svc, 600, profile=typing_user(st.rng))           # подмена за рабочим местом
    assert svc.blocked
    svc.end_session()
    assert svc.adaptation.pending() == {}                    # векторы сеанса отброшены


def test_password_change_reenrollment_flow():
    ctx = make_ctx()
    provision(ctx)
    st = Station(ctx, seed=62)
    st.sync.startup()
    st.enroll.enroll_login(st.samples())
    svc = st.service()
    new_profile = login_user(st.rng, length=12)              # новый пароль другой длины
    assert svc.submit_verification("alice", "pw", login_key_times(st.rng, new_profile)) \
        is LoginDecision.REREGISTRATION_REQUIRED
    req_id = st.enroll.request_reenrollment("login")
    assert st.enroll.reenrollment_status() == "pending"
    ctx.issuing.decide_reenrollment(req_id, True, "root")     # администратор в панели
    assert st.enroll.reenrollment_status() == "approved"
    template = st.enroll.enroll_login(st.samples(profile=new_profile))
    assert template.version == 2                              # станция приняла (не откат)
    svc = st.service()
    assert svc.submit_verification("alice", "pw", login_key_times(st.rng, new_profile)) \
        in (LoginDecision.ACCEPT, LoginDecision.RITM_REJECT)


def test_server_stores_no_key_codes_or_text():
    ctx = make_ctx()
    provision(ctx)
    st = Station(ctx, seed=63)
    st.sync.startup()
    st.enroll.enroll_login(st.samples())
    svc = st.service()
    st.type(svc, 700)
    svc.end_session()
    st.enroll.enroll_continuous(svc.training)
    st.sync.flush_outbox(st.outbox)
    forbidden = ("password", "vkcode", "keystrokes", '"text"', '"keys"')
    for row in ctx.audit.query(limit=1000):
        dumped = json.dumps(row["details"], ensure_ascii=False)
        assert not any(word in dumped for word in forbidden)
    for _, item in ctx.issuing.pool_items(SID_A, "ws1", "continuous", "anchor"):
        assert all(name.startswith(("H.", "DD.", "UD.")) for name in item)
