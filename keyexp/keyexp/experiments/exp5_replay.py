"""Эксперимент 5. Атака повтором: ВОКПА (APCER) и ВОКПБП (BPCER).

Показатели — по методологии ГОСТ Р 58624.3-2019 (ИСО/МЭК 30107-3), без заявления
о соответствии. Атака — предъявление инструмента атаки; легитимная попытка —
настоящий ввод владельца. ВОКПА — доля атак, не распознанных детектором повтора
(критерий «слишком близко к шаблону» или совпадение с недавними принятыми
векторами RecentVectorsGuard); ВОКПБП — доля легитимных попыток, ошибочно
отнесённых к атакам. Дополнительно приводится доля атак, принятых системой
целиком (не распознаны повтором и прошли порог).

Инструменты атаки (на проверке входа по паролю):
* A1 — точный повтор записанной принятой попытки владельца (проверяет
  RecentVectorsGuard; параметр — давность записи в принятых попытках);
* A2 — повтор записи с шумом амплитуды σ по отметкам времени (кривая ВОКПА(σ));
* A3 — синтез по центру украденного шаблона с шумом σ (проверяет критерий
  «слишком близко к шаблону»).

Модель шума: независимый гауссов сдвиг каждой отметки нажатия и отпускания на σ;
признаки пересчитываются функциями прототипа; если шум нарушил порядок нажатий,
попытка считается дефектной (атака не сформирована).
"""
from __future__ import annotations

import numpy as np

from keyauth.config import FeatureConfig
from keyauth.features import fixed_text
from keyauth.model.method import Method
from keyauth.model.policy import Policy
from keyauth.scoring import BuildConfig, TemplateScorer
from keyauth.scoring.decision import score_from_normalized
from keyauth.scoring.replay import RecentVectorsGuard, too_close_to_template

from .. import metrics, reporting
from ..config import ExperimentConfig, write_env
from ..data import input_hash
from . import common

NAME = "exp5_replay"
L = 10


def _vec_to_key_times(vec):
    holds = vec[:L]
    dd = vec[L:2 * L - 1]
    down = np.concatenate([[0.0], np.cumsum(dd)])
    return list(zip(down.tolist(), (down + holds).tolist()))


def _noisy_vector(key_times, sigma_s, cfg, rng):
    kt = [(d + rng.normal(0, sigma_s), u + rng.normal(0, sigma_s)) for d, u in key_times]
    return fixed_text.extract_repetition(kt, cfg, L)


def _flagged(scorer, policy, vec, guard):
    r_replay = float(scorer.normalized(vec, Method(policy.replay_method))[0])
    return too_close_to_template(r_replay, policy) or guard.is_replay(np.asarray(vec, float))


def run(cfg: ExperimentConfig, dataset) -> dict:
    out = cfg.out_dir(NAME)
    rng = cfg.rng(NAME)
    sec = cfg.section("replay")
    proto = cfg.section("protocol")
    enroll_s = int(proto.get("enroll_session", 1))
    verify_s = int(proto.get("verify_session", 2))
    policy = Policy()
    cfg_feat = FeatureConfig()
    n_def = int(cfg.section("login").get("n_reference_default", 12))
    sigma_ms = [float(s) for s in sec.get("sigma_grid_ms", [0, 0.5, 1, 2, 3, 5, 7, 10, 15, 20, 30, 50])]
    ages = [int(a) for a in sec.get("replay_ages", [1, 2, 4, 8, 16])]
    build_cfg = BuildConfig(methods=(policy.login_method, policy.replay_method),
                            calibration_quantile=float(cfg.section("build").get(
                                "calibration_quantile", 0.95)))
    data = common.load_login(dataset, enroll_s, verify_s)
    pids = common.cap(cfg, list(data.enroll))

    K = policy.recent_vectors_count
    work = Method(policy.login_method)

    # ---- BPCER: легитимные попытки владельца через детектор повтора ----
    bp_flagged = bp_total = 0
    # ---- A2/A3 по сетке σ ----
    a2_flag = {s: [0, 0] for s in sigma_ms}      # [не распознано, всего]
    a2_succ = {s: 0 for s in sigma_ms}
    a3_flag = {s: [0, 0] for s in sigma_ms}
    a3_succ = {s: 0 for s in sigma_ms}
    a2_defect = {s: 0 for s in sigma_ms}
    # ---- A1 по давности ----
    a1_miss = {a: [0, 0] for a in ages}

    for p in pids:
        sc = common.login_scorer(data.enroll[p][:n_def], p, build_cfg)
        mean_vec = np.asarray(sc.template.feature_mean, float)
        genuine = data.verify[p]
        # хронология принятых попыток владельца: эталоны + принятые проверки.
        accepted = list(data.enroll[p][:n_def])
        for v in genuine:
            s = float(sc.scores(v[None, :], work)[0])
            if s >= policy.login_threshold:
                accepted.append(v)
        accepted = np.asarray(accepted)

        # BPCER: онлайн-проверка. Детектор сравнивает попытку только с ранее
        # принятыми векторами (как LoginVerifier): guard накапливает принятые
        # (не распознанные как повтор) вводы, текущая попытка в него не входит.
        bp_guard = RecentVectorsGuard(
            sc.template.feature_mad, K, policy.recent_vectors_min_distance,
            initial=[r.tolist() for r in data.enroll[p][:n_def][-K:]])
        for v in genuine:
            bp_total += 1
            if _flagged(sc, policy, v, bp_guard):
                bp_flagged += 1
                continue                       # распознано как повтор — вход не засчитан
            if float(sc.scores(v[None, :], work)[0]) >= policy.login_threshold:
                bp_guard.remember(v)           # принятый ввод запоминается

        # A1: точный повтор принятой попытки давности age.
        guard_full = RecentVectorsGuard(sc.template.feature_mad, K,
                                        policy.recent_vectors_min_distance)
        for v in accepted:
            guard_full.remember(v)
        for a in ages:
            if len(accepted) > a:
                target = accepted[-a]       # записана a принятых попыток назад
                a1_miss[a][1] += 1
                # не распознано, если вне набора недавних и не слишком близко
                if not _flagged(sc, policy, target, guard_full):
                    a1_miss[a][0] += 1

        # A2: повтор свежей принятой записи (age=1, в наборе недавних) с шумом σ.
        base_kt = _vec_to_key_times(accepted[-1])
        guard_a = RecentVectorsGuard(sc.template.feature_mad, K,
                                     policy.recent_vectors_min_distance,
                                     initial=[r.tolist() for r in accepted[-K:]])
        # A3: синтез по центру шаблона с шумом σ.
        center_kt = _vec_to_key_times(mean_vec)
        n_rep = int(sec.get("attacks_per_user", 20))
        for s_ms in sigma_ms:
            s = s_ms / 1000.0
            for _ in range(n_rep):
                v2 = _noisy_vector(base_kt, s, cfg_feat, rng)
                a2_flag[s_ms][1] += 1
                if v2 is None:
                    a2_defect[s_ms] += 1
                    continue
                flagged = _flagged(sc, policy, v2, guard_a)
                if not flagged:
                    a2_flag[s_ms][0] += 1
                    if float(sc.scores(v2[None, :], work)[0]) >= policy.login_threshold:
                        a2_succ[s_ms] += 1
                v3 = _noisy_vector(center_kt, s, cfg_feat, rng)
                a3_flag[s_ms][1] += 1
                if v3 is None:
                    continue
                guard_c = RecentVectorsGuard(sc.template.feature_mad, K,
                                             policy.recent_vectors_min_distance)
                flagged3 = _flagged(sc, policy, v3, guard_c)
                if not flagged3:
                    a3_flag[s_ms][0] += 1
                    if float(sc.scores(v3[None, :], work)[0]) >= policy.login_threshold:
                        a3_succ[s_ms] += 1

    bpcer = metrics.rate_with_ci(bp_flagged, bp_total)

    rows = []
    for s_ms in sigma_ms:
        a2 = metrics.rate_with_ci(a2_flag[s_ms][0], a2_flag[s_ms][1])
        a3 = metrics.rate_with_ci(a3_flag[s_ms][0], a3_flag[s_ms][1])
        rows.append([s_ms,
                     round(a2["rate"], 4), round(a2["ci_low"], 4), round(a2["ci_high"], 4),
                     round(a2_succ[s_ms] / a2_flag[s_ms][1], 4),
                     round(a3["rate"], 4), round(a3["ci_low"], 4), round(a3["ci_high"], 4),
                     round(a3_succ[s_ms] / a3_flag[s_ms][1], 4),
                     round(a2_defect[s_ms] / a2_flag[s_ms][1], 4)])
    reporting.save_csv(out / "apcer_vs_sigma.csv",
                       ["sigma_ms", "apcer_a2", "a2_ci_low", "a2_ci_high", "a2_full_success",
                        "apcer_a3", "a3_ci_low", "a3_ci_high", "a3_full_success", "a2_defect_rate"],
                       rows)
    reporting.save_csv(out / "apcer_replay_age.csv",
                       ["replay_age_accepts", "apcer", "n", "ci_low", "ci_high"],
                       [[a, round(metrics.rate_with_ci(*a1_miss[a])["rate"], 4), a1_miss[a][1],
                         round(metrics.rate_with_ci(*a1_miss[a])["ci_low"], 4),
                         round(metrics.rate_with_ci(*a1_miss[a])["ci_high"], 4)] for a in ages])

    fig, ax = reporting.figure(8.5)
    ax.plot(sigma_ms, [r[1] for r in rows], "o-", label="A2 — повтор записи с шумом")
    ax.plot(sigma_ms, [r[5] for r in rows], "s-", label="A3 — синтез по центру шаблона")
    ax.axhline(bpcer["rate"], color="gray", ls="--", lw=0.8,
               label=f"ВОКПБП = {reporting.fmt_pct(bpcer['rate'])}")
    ax.set_xlabel("Амплитуда шума σ, мс")
    ax.set_ylabel("ВОКПА (доля атак, не распознанных повтором)")
    ax.legend(fontsize=8)
    reporting.save_fig(fig, out / "apcer_vs_sigma.png")

    caps = reporting.Captions()
    caps.figure("apcer_vs_sigma.png", "Кривые ВОКПА от амплитуды шума для повтора записи и синтеза по шаблону")
    caps.table("apcer_vs_sigma.csv", "ВОКПА и доля полного успеха атаки повтором по амплитуде шума")
    caps.table("apcer_replay_age.csv", "ВОКПА точного повтора по давности записи (предел RecentVectorsGuard)")
    caps.write(out / "figures.md")

    summary = {
        "participants": len(pids), "bpcer": bpcer["rate"], "recent_vectors_count": K,
        "apcer_a3_sigma0": a3_flag[0.0][0] / a3_flag[0.0][1] if a3_flag[0.0][1] else None,
        "apcer_a1_age_gt_K": {a: metrics.rate_with_ci(*a1_miss[a])["rate"] for a in ages if a > K},
    }
    reporting.save_json(out / "summary.json", summary)
    write_env(out, NAME, cfg, input_hash(dataset.input_files))
    reporting.write_markdown(
        out / "summary.md", "Эксперимент 5. Атака повтором",
        [("Показатели",
          f"ВОКПБП = {reporting.fmt_pct(bpcer['rate'])} "
          f"[{reporting.fmt_pct(bpcer['ci_low'])};{reporting.fmt_pct(bpcer['ci_high'])}]. "
          f"ВОКПА синтеза по центру при σ=0: "
          f"{reporting.fmt_pct(summary['apcer_a3_sigma0']) if summary['apcer_a3_sigma0'] is not None else '—'} "
          "(критерий «слишком близко к шаблону» распознаёт точный синтез)."),
         ("Предел защиты от повтора записи",
          f"RecentVectorsGuard хранит K = {K} последних принятых векторов: точный повтор "
          "давностью больше K не распознаётся (см. apcer_replay_age.csv)."),
         ("Программный повтор",
          "При программном вводе (флаг LLKHF_INJECTED) окно с внедрёнными событиями "
          "блокируется всегда (max_injected_per_window = 0); кривые относятся к худшему "
          "случаю — аппаратному эмулятору без флага.")])
    return summary
