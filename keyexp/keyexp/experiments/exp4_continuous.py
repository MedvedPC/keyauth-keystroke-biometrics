"""Эксперимент 4. Непрерывный режим: обнаружение подмены и ложные блокировки.

Подмена имитируется склейкой потоков: сначала владелец (разогрев, наполнение
набора недавних принятых векторов), затем со случайной позиции — другой участник;
между потоками вставляется пауза больше max_interval_s, чтобы пары нажатий двух
людей не попали в признаки одного окна. Поток прогоняется через рабочий модуль
непрерывного контроля прототипа (ContinuousMonitor: окна, голосование,
накопление уверенности, RecentVectorsGuard, реакция). Измеряются число нажатий
до блокировки и доля подмен, обнаруженных за заданные горизонты, а также доля
ложных блокировок владельца. Отдельно — чувствительность к параметрам политики.
"""
from __future__ import annotations

from dataclasses import replace

import numpy as np

from keyauth.config import FeatureConfig
from keyauth.events import KeyEvent
from keyauth.model.policy import Policy
from keyauth.scoring import BuildConfig
from keyauth.scoring.decision import ContinuousScorer
from keyauth.scoring.replay import RecentVectorsGuard
from keyauth.service.audit import InMemoryAuditLog
from keyauth.service.monitor import ContinuousMonitor
from keyauth.service.reaction import Reactor
from keyauth.platform_.fakes import FakeSessionController

from .. import metrics, reporting
from ..config import ExperimentConfig, write_env
from ..data import input_hash
from . import common

NAME = "exp4_continuous"


def _shift(events, dt):
    return [KeyEvent(e.key_class, e.is_down, e.t + dt, e.injected) for e in events]


def _down_chunks(events, step):
    """Режет поток на срезы по ``step`` нажатий (для подсчёта ложных блокировок
    владельца, где после каждой блокировки нужен перезапуск)."""
    chunks, cur, downs = [], [], 0
    for e in events:
        cur.append(e)
        if e.is_down:
            downs += 1
            if downs >= step:
                chunks.append(cur); cur = []; downs = 0
    if cur:
        chunks.append(cur)
    return chunks


def _truncate_downs(events, max_down):
    """Префикс потока, содержащий не более ``max_down`` нажатий (с отпусканиями)."""
    out, downs = [], 0
    for e in events:
        out.append(e)
        if e.is_down:
            downs += 1
            if downs >= max_down:
                break
    return out


def _make_monitor(template, policy, feat_cfg, guard_initial=None):
    scorer = ContinuousScorer(template, policy)
    guard = RecentVectorsGuard(template.feature_mad, policy.recent_vectors_count,
                               policy.recent_vectors_min_distance, initial=guard_initial)
    audit = InMemoryAuditLog()
    reactor = Reactor(FakeSessionController(), audit)
    mon = ContinuousMonitor(scorer, feat_cfg, policy.window_keystrokes, policy.window_step,
                            guard, reactor, audit)
    return mon


def _warm_up(template, policy, feat_cfg, owner_prefix):
    """Прогоняет разогрев владельцем один раз; возвращает набор недавних принятых
    векторов (snapshot RecentVectorsGuard) для повторного использования по чужим."""
    mon = _make_monitor(template, policy, feat_cfg)
    mon.add_events(owner_prefix)
    mon.process()
    return mon._guard.snapshot()


def _run_impersonation(template, policy, feat_cfg, owner_tail, impostor, step,
                       max_downs, guard_initial):
    """Возвращает (обнаружено, нажатий_до_блокировки) для одной подмены.

    Разогрев владельца учтён через guard_initial и начальную уверенность 1.0;
    здесь подаётся короткий «хвост» владельца и затем поток чужого одним пакетом.
    Нажатий до блокировки = номер блокирующего окна × шаг окна за вычетом «хвоста»:
    окно i покрывает нажатия [i·шаг, i·шаг+размер).
    """
    mon = _make_monitor(template, policy, feat_cfg, guard_initial=guard_initial)
    n_tail = sum(1 for e in owner_tail if e.is_down)
    if owner_tail:
        mon.add_events(owner_tail)
        mon.process()
        mon.reset()                  # владелец только что подтверждён
    t0 = (owner_tail[-1].t if owner_tail else 0.0) + 5.0
    imp = _truncate_downs(impostor, max_downs + policy.window_keystrokes)
    imp = _shift(imp, t0 - (imp[0].t if imp else 0.0))
    mon.add_events(imp)
    results = mon.process()
    for i, r in enumerate(results):
        if r.block:
            consumed = i * step + policy.window_keystrokes - n_tail
            return True, max(1, consumed)
    return False, max_downs


def _tail(prefix, size):
    """Последние ~size нажатий владельца (хвост для первого окна подмены)."""
    downs = [i for i, e in enumerate(prefix) if e.is_down]
    if len(downs) <= size:
        return list(prefix)
    return prefix[downs[-size]:]


def _count_false_blocks(template, policy, feat_cfg, owner_events, step):
    """Число блокировок владельца за его сессию (с перезапуском после блокировки)."""
    mon = _make_monitor(template, policy, feat_cfg)
    blocks = 0
    for chunk in _down_chunks(owner_events, step):
        mon.add_events(chunk)
        mon.process()
        if mon.blocked:
            blocks += 1
            mon.reset()
    return blocks


def _owner_prefix(events, lo, hi, rng):
    downs = [i for i, e in enumerate(events) if e.is_down]
    if len(downs) <= lo:
        return events
    n = int(rng.integers(lo, min(hi, len(downs))))
    end = downs[n] if n < len(downs) else len(events)
    return events[:end]


def _skip(out, cfg, dataset, name, tpids, n_train) -> dict:
    """Эксперимент пропущен: данных не хватает (меньше двух участников с обеими сессиями)."""
    summary = {"templates": len(tpids), "skipped": "недостаточно данных"}
    reporting.save_json(out / "summary.json", summary)
    write_env(out, NAME, cfg, input_hash(dataset.input_files))
    reporting.write_markdown(
        out / "summary.md", "Эксперимент 4. Непрерывный режим",
        [("Условия", f"Шаблонов построено: {len(tpids)} (нужно не меньше двух: "
                     f"владелец и «чужой»); обучающих окон {n_train}."),
         ("Результат", "Эксперимент пропущен: данных недостаточно. Запускать после "
                       "сбора сессий шаблона и проверки у нескольких участников.")])
    return summary


def run(cfg: ExperimentConfig, dataset) -> dict:
    out = cfg.out_dir(NAME)
    rng = cfg.rng(NAME)
    sec = cfg.section("continuous")
    proto = cfg.section("protocol")
    enroll_s = int(proto.get("enroll_session", 1))
    verify_s = int(proto.get("verify_session", 2))
    fp = common.FreeProtocol.from_config(cfg)
    # Детектор повтора записи (RecentVectorsGuard) в этом эксперименте отключается:
    # он предназначен для атаки повтором (эксперимент 5), а подмену живым
    # пользователем обнаруживает накопление уверенности. При включённом детекторе
    # он срабатывает на окнах чужого с низким покрытием (импутация средним шаблона
    # сближает их с эталоном) и подменяет собой измеряемый механизм обнаружения.
    base_policy = Policy()
    disable_guard = bool(sec.get("disable_replay_guard", True))
    policy = replace(base_policy, recent_vectors_count=0) if disable_guard else base_policy
    feat_cfg = FeatureConfig()
    size = policy.window_keystrokes
    step = policy.window_step
    n_train = policy.training_window_count
    build_cfg = BuildConfig(methods=(policy.continuous_method,),
                            calibration_quantile=float(cfg.section("build").get(
                                "calibration_quantile", 0.95)))
    prefix_lo = int(sec.get("prefix_min", 300))
    prefix_hi = int(sec.get("prefix_max", 1200))
    max_downs = int(sec.get("max_impostor_keystrokes", 600))
    horizons = [int(h) for h in sec.get("detect_horizons", [100, 200, 500])]
    sens_impostors = int(sec.get("sensitivity_impostors", 20))

    pids = common.cap(cfg, [p for p in dataset.participants()
                            if common.has_sessions(dataset, p, fp)])
    templates, owner_stream = {}, {}
    for p in pids:
        tmpl = common.build_continuous(dataset, p, fp.enroll_sessions, "classes", size, step,
                                       feat_cfg, build_cfg, policy, n_train,
                                       task=fp.enroll_task)
        if tmpl is None:
            continue
        ev = common.free_stream(dataset, p, fp.verify_sessions, "classes", fp.verify_task)
        if sum(1 for e in ev if e.is_down) < prefix_lo + 50:
            continue
        templates[p] = tmpl
        owner_stream[p] = ev
    tpids = list(templates)
    if len(tpids) < 2:          # нужна хотя бы одна пара «владелец × чужой»
        return _skip(out, cfg, dataset, NAME, tpids, n_train)

    # --- основная политика: все пары владелец × чужой ---
    latencies, detected_flags = [], []
    per_owner_detect = {}
    for p in tpids:
        prefix = _owner_prefix(owner_stream[p], prefix_lo, prefix_hi, rng)
        snap = _warm_up(templates[p], policy, feat_cfg, prefix)   # разогрев один раз на владельца
        tail = _tail(prefix, size)
        det_p = []
        for q in tpids:
            if q == p:
                continue
            det, lat = _run_impersonation(templates[p], policy, feat_cfg, tail,
                                          owner_stream[q], step, max_downs, snap)
            detected_flags.append(det)
            det_p.append((det, lat))
            if det:
                latencies.append(lat)
        per_owner_detect[p] = det_p

    detected = int(np.sum(detected_flags))
    total = len(detected_flags)
    lat_arr = np.array(latencies) if latencies else np.array([max_downs])
    horizon_rates = {}
    for h in horizons:
        k = int(np.sum([(d and l <= h) for lst in per_owner_detect.values() for (d, l) in lst]))
        horizon_rates[h] = metrics.rate_with_ci(k, total)

    # --- ложные блокировки владельца ---
    fb_counts, fb_per1000, fb_per_hour = [], [], []
    owners_with_block = 0
    for p in tpids:
        ev = owner_stream[p]
        ndown = sum(1 for e in ev if e.is_down)
        span_h = max((ev[-1].t - ev[0].t) / 3600.0, 1e-9)
        b = _count_false_blocks(templates[p], policy, feat_cfg, ev, step)
        fb_counts.append(b)
        fb_per1000.append(1000.0 * b / ndown)
        fb_per_hour.append(b / span_h)
        owners_with_block += int(b > 0)

    reporting.save_csv(out / "detection_summary.csv",
                       ["metric", "value"],
                       [["n_templates", len(tpids)],
                        ["impersonation_pairs", total],
                        ["detected", detected],
                        ["detection_rate", round(detected / total, 4) if total else 0],
                        ["latency_median_keystrokes", float(np.median(lat_arr))],
                        ["latency_p90_keystrokes", float(np.percentile(lat_arr, 90))],
                        *[[f"detected_within_{h}", round(horizon_rates[h]["rate"], 4)] for h in horizons],
                        ["owners_with_false_block", owners_with_block],
                        ["false_block_per_1000_mean", round(float(np.mean(fb_per1000)), 4)],
                        ["false_block_per_hour_mean", round(float(np.mean(fb_per_hour)), 4)]])

    fig, ax = reporting.figure(8.0)
    ax.hist(lat_arr, bins=30)
    ax.set_xlabel("Нажатий до блокировки при подмене")
    ax.set_ylabel("Число пар")
    reporting.save_fig(fig, out / "latency_hist.png")

    # --- чувствительность: трейд-офф «время обнаружения — ложные блокировки/час» ---
    grids = {
        "window_keystrokes": [int(x) for x in sec.get("grid_window", [20, 40, 80])],
        "continuous_threshold": [float(x) for x in sec.get("grid_threshold", [0.3, 0.4, 0.5, 0.6])],
        "confidence_decay": [float(x) for x in sec.get("grid_decay", [0.8, 0.9, 0.95])],
        "confidence_block": [float(x) for x in sec.get("grid_block", [0.2, 0.3, 0.4])],
    }
    sens_rows = []
    sens_pids = tpids
    rng_imp = cfg.rng(NAME + "_sens")
    for param, values in grids.items():
        for val in values:
            pol = replace(policy, **{param: val})
            # размер окна меняет шаблон; прочее — только политику
            need_rebuild = param == "window_keystrokes"
            lat_s, det_s, fb_h = [], [], []
            for p in sens_pids:
                if need_rebuild:
                    tmpl = common.build_continuous(dataset, p, fp.enroll_sessions, "classes", val, step,
                                                   feat_cfg, build_cfg, pol, n_train,
                                                   task=fp.enroll_task)
                    if tmpl is None:
                        continue
                else:
                    tmpl = templates[p]
                prefix = _owner_prefix(owner_stream[p], prefix_lo, prefix_hi, rng_imp)
                snap = _warm_up(tmpl, pol, feat_cfg, prefix)
                tail = _tail(prefix, pol.window_keystrokes)
                others = [q for q in sens_pids if q != p]
                pick = rng_imp.choice(len(others), size=min(sens_impostors, len(others)),
                                      replace=False)
                for qi in pick:
                    q = others[int(qi)]
                    det, lat = _run_impersonation(tmpl, pol, feat_cfg, tail,
                                                  owner_stream[q], step, max_downs, snap)
                    det_s.append(det)
                    if det:
                        lat_s.append(lat)
                ev = owner_stream[p]
                span_h = max((ev[-1].t - ev[0].t) / 3600.0, 1e-9)
                fb_h.append(_count_false_blocks(tmpl, pol, feat_cfg, ev, step) / span_h)
            sens_rows.append([param, val,
                              round(float(np.mean(det_s)), 4) if det_s else 0.0,
                              round(float(np.median(lat_s)), 1) if lat_s else float(max_downs),
                              round(float(np.mean(fb_h)), 3) if fb_h else 0.0])
    reporting.save_csv(out / "sensitivity.csv",
                       ["parameter", "value", "detection_rate", "latency_median", "false_block_per_hour"],
                       sens_rows)

    caps = reporting.Captions()
    caps.figure("latency_hist.png", "Распределение числа нажатий до блокировки при подмене пользователя")
    caps.table("detection_summary.csv", "Показатели непрерывного режима при подмене пользователя")
    caps.table("sensitivity.csv",
               "Чувствительность непрерывного режима к параметрам политики")
    caps.write(out / "figures.md")

    summary = {
        "templates": len(tpids),
        "pairs": total,
        "detection_rate": detected / total if total else 0.0,
        "latency_median": float(np.median(lat_arr)),
        "latency_p90": float(np.percentile(lat_arr, 90)),
        "owners_with_false_block": owners_with_block,
        "false_block_per_hour_mean": float(np.mean(fb_per_hour)) if fb_per_hour else 0.0,
    }
    summary["replay_guard_disabled"] = disable_guard
    reporting.save_json(out / "summary.json", summary)
    write_env(out, NAME, cfg, input_hash(dataset.input_files),
              extra={"replay_guard_disabled": disable_guard})
    reporting.write_markdown(
        out / "summary.md", "Эксперимент 4. Непрерывный режим",
        [("Условия",
          f"Шаблонов: {len(tpids)}; окно {size}, шаг {step}, метод {policy.continuous_method}; "
          f"разогрев владельцем {prefix_lo}–{prefix_hi} нажатий, пауза при склейке 5 с, "
          f"лимит потока чужого {max_downs} нажатий. Детектор повтора записи "
          f"{'отключён (оценивается в эксперименте 5)' if disable_guard else 'включён'}; "
          "подмена обнаруживается накоплением уверенности."),
         ("Обнаружение подмены",
          f"Обнаружено {reporting.fmt_pct(summary['detection_rate'])} из {total} пар; "
          f"медиана {summary['latency_median']:.0f}, 90-й процентиль "
          f"{summary['latency_p90']:.0f} нажатий; по горизонтам: "
          + ", ".join(f"≤{h}: {reporting.fmt_pct(horizon_rates[h]['rate'])}" for h in horizons) + "."),
         ("Ложные блокировки",
          f"Владельцев хотя бы с одной блокировкой: {owners_with_block} из {len(tpids)}; "
          f"в среднем {np.mean(fb_per_hour):.2f} блокировок в час набора."),
         ("Чувствительность", "Трейд-офф «время обнаружения — ложные блокировки в час» по "
          "одному параметру вокруг значений политики — в sensitivity.csv.")])
    return summary
