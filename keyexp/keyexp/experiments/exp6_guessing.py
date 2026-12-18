"""Эксперимент 6. Подбор ритма при известном пароле.

Опирается на подход ГОСТ Р 52633.3-2011 (по аналогии): стойкость к подбору
оценивается тремя путями.

1. Естественные «чужие» образы — реальные вводы того же пароля другими участниками.
2. Синтетические образы — 10^5…10^6 векторов на пользователя из популяционного
   распределения таймингов пароля. Распределение — многомерное логнормальное
   по удержаниям H и интервалам «нажатие→нажатие» DD (независимый вариант — те же
   маргинальные распределения без корреляций); ковариация складывается из разброса
   средних участников и средней внутриучастниковой ковариации; целевой участник
   из распределения исключён.
3. При нулевом числе принятых синтетических попыток — оценка вероятности по хвосту
   аппроксимированного распределения нормированных расстояний r (нормальная
   аппроксимация и обобщённое распределение Парето) плюс верхняя граница «правила
   трёх» 3/N.

Итог сопоставляется с лимитом неудачных проверок ритма (max_ritm_failures):
вероятность подбора за N попыток P = 1 − (1 − p)^N.
"""
from __future__ import annotations

import numpy as np
from scipy import stats

from keyauth.model.method import Method
from keyauth.model.policy import Policy
from keyauth.scoring import BuildConfig

from .. import metrics, reporting
from ..config import ExperimentConfig, write_env
from ..data import input_hash
from . import common

NAME = "exp6_guessing"
L = 10
_MIN_S = 0.001


def _log_feats(vectors):
    """log-удержания (10) и log-интервалов «нажатие→нажатие» (9) по векторам пароля."""
    H = np.clip(vectors[:, :L], _MIN_S, None)
    DD = np.clip(vectors[:, L:2 * L - 1], _MIN_S, None)
    return np.log(np.concatenate([H, DD], axis=1))


def _to_login_vectors(logx):
    """Из log-признаков (19) восстанавливает позиционные векторы пароля (28)."""
    x = np.exp(logx)
    H = x[:, :L]
    DD = x[:, L:]
    UD = DD - H[:, :L - 1]
    return np.concatenate([H, DD, UD], axis=1)


def _tail_estimates(r, r_star):
    """Оценка P(r ≤ r*) по хвосту: нормальная и обобщённое Парето."""
    mu, sd = float(np.mean(r)), float(np.std(r))
    p_norm = float(stats.norm.cdf((r_star - mu) / sd)) if sd > 0 else 0.0
    # GPD по нижнему хвосту: превышения u − r для r ниже 1-го процентиля.
    u = float(np.quantile(r, 0.01))
    exc = (u - r)[r < u]
    p_gpd = None
    if exc.size >= 20 and r_star < u:
        try:
            c, loc, scale = stats.genpareto.fit(exc, floc=0.0)
            frac = exc.size / r.size
            p_gpd = float(frac * stats.genpareto.sf(u - r_star, c, loc=0.0, scale=scale))
        except Exception:
            p_gpd = None
    return p_norm, p_gpd


def run(cfg: ExperimentConfig, dataset) -> dict:
    out = cfg.out_dir(NAME)
    rng = cfg.rng(NAME)
    sec = cfg.section("guessing")
    proto = cfg.section("protocol")
    enroll_s = int(proto.get("enroll_session", 1))
    verify_s = int(proto.get("verify_session", 2))
    policy = Policy()
    n_def = int(cfg.section("login").get("n_reference_default", 12))
    N = int(sec.get("population_size", 1_000_000))
    chunk = int(sec.get("chunk", 100_000))
    work = Method(policy.login_method)
    r_star = -np.log2(policy.login_threshold)
    N_attempts = policy.max_ritm_failures
    build_cfg = BuildConfig(methods=(work.value,), calibration_quantile=float(
        cfg.section("build").get("calibration_quantile", 0.95)))
    data = common.load_login(dataset, enroll_s, verify_s)
    pids = common.cap(cfg, list(data.enroll))

    # Популяционная статистика в log-пространстве (все повторения обеих сессий).
    all_reps = {p: np.vstack([data.enroll[p], data.verify[p]]) for p in pids}
    means = {p: _log_feats(all_reps[p]).mean(axis=0) for p in pids}
    withins = {p: np.cov(_log_feats(all_reps[p]), rowvar=False) for p in pids}
    dim = 2 * L - 1

    def population(exclude):
        others = [p for p in pids if p != exclude]
        M = np.vstack([means[p] for p in others])
        between = np.cov(M, rowvar=False)
        within = np.mean([withins[p] for p in others], axis=0)
        mean = M.mean(axis=0)
        cov = between + within
        cov += 1e-9 * np.eye(dim)
        return mean, cov

    rows = []
    for p in pids:
        sc = common.login_scorer(data.enroll[p][:n_def], p, build_cfg)
        # естественные чужие
        nat = np.vstack([data.verify[q] for q in pids if q != p])
        s_nat = sc.scores(nat, work)
        p_nat = float(np.mean(s_nat >= policy.login_threshold))

        mean, cov = population(p)
        Lc = np.linalg.cholesky(cov)
        mean_diag = mean
        diag_std = np.sqrt(np.diag(cov))
        accepted = accepted_indep = 0
        r_sample = np.empty(N)
        pos = 0
        for start in range(0, N, chunk):
            m = min(chunk, N - start)
            z = rng.standard_normal((m, dim))
            logx = mean + z @ Lc.T
            vec = _to_login_vectors(logx)
            r = sc.normalized(vec, work)
            r_sample[pos:pos + m] = r
            pos += m
            accepted += int(np.sum(score_ge(r, policy.login_threshold)))
            # независимый вариант: те же маргинали, без корреляций
            logx_i = mean_diag + z * diag_std
            vec_i = _to_login_vectors(logx_i)
            r_i = sc.normalized(vec_i, work)
            accepted_indep += int(np.sum(score_ge(r_i, policy.login_threshold)))

        p_syn = accepted / N
        p_syn_i = accepted_indep / N
        p_norm, p_gpd = _tail_estimates(r_sample, r_star)
        rule3 = metrics.rule_of_three_upper(N) if accepted == 0 else None
        p_point = p_syn if accepted > 0 else (p_gpd if p_gpd is not None else p_norm)
        P3_syn = 1 - (1 - p_point) ** N_attempts
        P3_nat = 1 - (1 - p_nat) ** N_attempts
        rows.append([p, round(p_nat, 5), accepted, p_syn, accepted_indep, p_syn_i,
                     round(float(r_sample.min()), 3), p_norm,
                     (p_gpd if p_gpd is not None else ""), (rule3 if rule3 else ""),
                     round(P3_nat, 5), P3_syn])

    reporting.save_csv(out / "guessing_per_user.csv",
                       ["participant", "p_natural", "synth_accepted", "p_synth",
                        "synth_accepted_indep", "p_synth_indep", "r_min", "tail_normal",
                        "tail_gpd", "rule_of_three", "P_natural_3attempts", "P_synth_3attempts"],
                       rows)

    p_nat_all = np.array([r[1] for r in rows])
    zero_acc = int(np.sum([r[2] == 0 for r in rows]))
    fig, ax = reporting.figure(8.0)
    ax.hist(p_nat_all, bins=20)
    ax.set_xlabel("Доля принятых естественных чужих попыток на пользователя")
    ax.set_ylabel("Число пользователей")
    reporting.save_fig(fig, out / "natural_guessing_hist.png")

    caps = reporting.Captions()
    caps.figure("natural_guessing_hist.png",
                "Распределение доли принятых чужих вводов пароля по пользователям")
    caps.table("guessing_per_user.csv",
               "Подбор ритма при известном пароле: естественные и синтетические образы, оценка хвоста")
    caps.write(out / "figures.md")

    summary = {
        "participants": len(pids), "population_size": N,
        "p_natural_median": float(np.median(p_nat_all)),
        "p_natural_max": float(np.max(p_nat_all)),
        "users_zero_synthetic_accept": zero_acc,
        "r_star": float(r_star), "attempts_limit": N_attempts,
    }
    reporting.save_json(out / "summary.json", summary)
    write_env(out, NAME, cfg, input_hash(dataset.input_files))
    reporting.write_markdown(
        out / "summary.md", "Эксперимент 6. Подбор ритма при известном пароле",
        [("Условия",
          f"Участников: {len(pids)}; синтетическая популяция {N:,} векторов на пользователя "
          f"(многомерное логнормальное, целевой исключён); порог {policy.login_threshold} "
          f"(r* = {r_star:.2f}); лимит неудач ритма N = {N_attempts}."),
         ("Естественные чужие",
          f"Медиана доли принятых чужих вводов: {reporting.fmt_pct(summary['p_natural_median'])}, "
          f"максимум по пользователю: {reporting.fmt_pct(summary['p_natural_max'])}."),
         ("Синтетические образы",
          f"У {zero_acc} из {len(pids)} пользователей ни один синтетический вектор не принят; "
          "для них вероятность оценена по хвосту (нормальная аппроксимация, GPD, 3/N) — "
          "см. guessing_per_user.csv."),
         ("Сопоставление с лимитом",
          f"Вероятность подбора за N = {N_attempts} попыток P = 1 − (1 − p)^{N_attempts} "
          "приведена по столбцам P_*_3attempts.")])
    return summary


def score_ge(r, threshold):
    """Маска принятых: s = 2^(−r) ≥ threshold ⇔ r ≤ −log2(threshold)."""
    return r <= -np.log2(threshold)
