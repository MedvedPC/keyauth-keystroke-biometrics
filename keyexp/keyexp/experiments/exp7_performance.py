"""Эксперимент 7. Производительность.

Замеряется время построения шаблона (вход и непрерывный режим) и время проверки
одного вектора пароля и одного окна свободного набора. Числа получены в облачной
среде Linux (см. env.json); для записки их следует перезамерить тем же скриптом
на целевом стенде Windows.
"""
from __future__ import annotations

import time

import numpy as np

from keyauth.config import FeatureConfig
from keyauth.features import continuous
from keyauth.model.method import Method
from keyauth.model.policy import Policy
from keyauth.scoring import BuildConfig, TemplateScorer
from keyauth.scoring.decision import ContinuousScorer

from .. import modeling, reporting
from ..config import ExperimentConfig, write_env
from ..data import input_hash
from . import common

NAME = "exp7_performance"


def _timeit(fn, repeats):
    ts = np.empty(repeats)
    for i in range(repeats):
        t0 = time.perf_counter()
        fn()
        ts[i] = time.perf_counter() - t0
    return ts


def _row(name, ts):
    return [name, round(float(np.median(ts)) * 1e3, 4), round(float(np.percentile(ts, 90)) * 1e3, 4),
            round(float(ts.mean()) * 1e3, 4), len(ts)]


def run(cfg: ExperimentConfig, dataset) -> dict:
    out = cfg.out_dir(NAME)
    sec = cfg.section("performance")
    proto = cfg.section("protocol")
    enroll_s = int(proto.get("enroll_session", 1))
    verify_s = int(proto.get("verify_session", 2))
    policy = Policy()
    feat_cfg = FeatureConfig()
    reps_build = int(sec.get("build_repeats", 50))
    reps_score = int(sec.get("score_repeats", 2000))
    n_def = int(cfg.section("login").get("n_reference_default", 12))
    size, step = policy.window_keystrokes, policy.window_step

    fp = common.FreeProtocol.from_config(cfg)
    rows = []
    if dataset.has_password:
        pid = dataset.password_participants()[0]
        login_vecs = dataset.password_vectors(pid, enroll_s)[:n_def]
        login_cfg = BuildConfig()
        login_sc = TemplateScorer(modeling.build_login(common.user_id(pid), common.STATION,
                                                       login_vecs, login_cfg))
        one_login = dataset.password_vectors(pid, verify_s)[0:1]
        rows += [
            _row("Построение шаблона входа (12 вводов, 4 метода)",
                 _timeit(lambda: modeling.build_login(common.user_id(pid), common.STATION,
                                                      login_vecs, login_cfg), reps_build)),
            _row("Проверка одного вектора пароля (манхэттен)",
                 _timeit(lambda: login_sc.scores(one_login, Method(policy.login_method)),
                         reps_score)),
        ]

    cands = [p for p in dataset.participants() if common.has_sessions(dataset, p, fp)]
    if not cands:               # нет участника с сессиями шаблона и проверки
        summary = {"skipped": "недостаточно данных"}
        reporting.save_json(out / "summary.json", summary)
        write_env(out, NAME, cfg, input_hash(dataset.input_files))
        reporting.write_markdown(
            out / "summary.md", "Эксперимент 7. Производительность",
            [("Результат", "Эксперимент пропущен: данных недостаточно — нет участника "
                           f"с сессиями шаблона {fp.enroll_sessions} и проверки "
                           f"{fp.verify_sessions}.")])
        return summary
    cpid = cands[0]
    ev = common.free_stream(dataset, cpid, fp.enroll_sessions, "classes", fp.enroll_task)
    windows = modeling.window_feature_dicts(ev, size, step, feat_cfg)[:policy.training_window_count]
    cont_cfg = BuildConfig(methods=(policy.continuous_method,))
    cont_tmpl = modeling.build_continuous_any(common.user_id(cpid), common.STATION, windows,
                                              cont_cfg, policy)
    cont_scorer = ContinuousScorer(cont_tmpl, policy)
    sample_events = next(iter(continuous.iter_windows(ev, size, step)))
    rows += [
        _row("Построение шаблона непрерывного режима (50 окон, манхэттен)",
             _timeit(lambda: modeling.build_continuous_any(common.user_id(cpid), common.STATION,
                                                          windows, cont_cfg, policy), reps_build)),
        _row("Извлечение признаков одного окна",
             _timeit(lambda: continuous.extract_window(sample_events, feat_cfg), reps_score)),
        _row("Оценка одного окна (признаки + решение)",
             _timeit(lambda: cont_scorer.evaluate_window(
                 continuous.extract_window(sample_events, feat_cfg)), reps_score)),
    ]
    reporting.save_csv(out / "performance.csv",
                       ["operation", "median_ms", "p90_ms", "mean_ms", "repeats"], rows)

    caps = reporting.Captions()
    caps.table("performance.csv", "Время построения шаблона и проверки (среда из env.json)")
    caps.write(out / "figures.md")

    summary = {r[0]: {"median_ms": r[1], "p90_ms": r[2]} for r in rows}
    reporting.save_json(out / "summary.json", summary)
    write_env(out, NAME, cfg, input_hash(dataset.input_files))
    reporting.write_markdown(
        out / "summary.md", "Эксперимент 7. Производительность",
        [("Результаты (медиана)",
          "\n".join(f"{r[0]}: {r[1]} мс (p90 {r[2]} мс)" for r in rows)),
         ("Замечание",
          "Числа получены в среде, указанной в env.json (поле platform); для записки "
          "их нужно получить тем же скриптом на целевом стенде.")])
    return summary
