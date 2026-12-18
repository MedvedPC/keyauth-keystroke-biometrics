"""Эксперимент 2. Вход по паролю.

Шаблон строится по эталонным вводам пароля из сессии обучения; проверка — на
вводах проверочной сессии. «Чужие» — вводы того же пароля остальными участниками
(пароль ``vpwjkeurkb`` один у всех, это и есть сценарий «пароль известен»).
Информация о чужих в построение шаблона не попадает. Считаются FAR, FRR на рабочем
пороге политики, EER, ROC по методам сравнения и влияние числа эталонных вводов.
"""
from __future__ import annotations

import numpy as np

from keyauth.model.method import Method
from keyauth.model.policy import Policy
from keyauth.scoring.build import BuildConfig

from .. import metrics, reporting
from ..config import ExperimentConfig, write_env
from ..data import input_hash
from . import common

NAME = "exp2_login"
_METHOD_RU = {"manhattan_scaled": "манхэттенское (масшт.)", "euclidean": "евклидово",
              "mahalanobis": "Махаланобиса", "ocsvm": "одноклассовый SVM"}


def run(cfg: ExperimentConfig, dataset) -> dict:
    out = cfg.out_dir(NAME)
    rng = cfg.rng(NAME)
    sec = cfg.section("login")
    proto = cfg.section("protocol")
    enroll_s = int(proto.get("enroll_session", 1))
    verify_s = int(proto.get("verify_session", 2))
    methods = [Method(m) for m in cfg.section("build").get(
        "login_methods", ["manhattan_scaled", "euclidean", "mahalanobis", "ocsvm"])]
    n_def = int(sec.get("n_reference_default", 12))
    n_grid = [int(x) for x in sec.get("n_reference_grid", [5, 8, 12, 16, 20, 30, 50])]
    n_boot = int(sec.get("bootstrap", 1000))
    quant = float(cfg.section("build").get("calibration_quantile", 0.95))
    policy = Policy()
    data = common.load_login(dataset, enroll_s, verify_s)
    pids = common.cap(cfg, list(data.enroll))

    # Оценки при числе эталонов n_def по всем методам (для EER/ROC/порога).
    build_cfg = BuildConfig(calibration_quantile=quant)
    scorers = {p: common.login_scorer(data.enroll[p][:n_def], p, build_cfg) for p in pids}
    verify_mat = data.verify

    rows = []
    roc_payload = {}
    method_summaries = {}
    for m in methods:
        per_part = {}
        for p in pids:
            sc = scorers[p]
            gen = sc.scores(verify_mat[p], m)
            imp = np.concatenate([sc.scores(verify_mat[q], m) for q in pids if q != p])
            per_part[p] = (np.asarray(gen, float), np.asarray(imp, float))
        gen_all = np.concatenate([per_part[p][0] for p in pids])
        imp_all = np.concatenate([per_part[p][1] for p in pids])
        roc = metrics.roc_eer(gen_all, imp_all)
        far, frr = metrics.far_frr_at(gen_all, imp_all, policy.login_threshold)
        boot = metrics.bootstrap_eer(per_part, n_boot, rng)
        # Средний EER по пользователям (у кого есть и свои, и чужие — всегда).
        per_user_eer = [metrics.roc_eer(per_part[p][0], per_part[p][1]).eer for p in pids]
        rows.append([m.value, round(boot["eer"], 4), round(boot["ci_low"], 4),
                     round(boot["ci_high"], 4), round(float(np.mean(per_user_eer)), 4),
                     round(far, 4), round(frr, 4), round(roc.auc, 4),
                     roc.n_genuine, roc.n_impostor])
        roc_payload[f"{m.value}_far"] = roc.far
        roc_payload[f"{m.value}_tar"] = roc.tar
        # оценки «своих» и «чужих» вводов: по ним выбирается порог политики
        # (keyexp.pick_threshold), не подбирая его на глаз
        np.savez(out / f"scores_{m.value}.npz", genuine=gen_all, impostor=imp_all)
        method_summaries[m.value] = {"eer": boot["eer"], "ci": (boot["ci_low"], boot["ci_high"]),
                                     "far": far, "frr": frr}

    reporting.save_csv(out / "login_methods.csv",
                       ["method", "eer", "eer_ci_low", "eer_ci_high", "eer_per_user_mean",
                        f"far@{policy.login_threshold}", f"frr@{policy.login_threshold}",
                        "auc", "n_genuine", "n_impostor"], rows)

    # ROC-кривые по методам.
    fig, ax = reporting.figure(9.5)
    for m in methods:
        ax.plot(roc_payload[f"{m.value}_far"], roc_payload[f"{m.value}_tar"],
                label=_METHOD_RU[m.value])
    ax.plot([0, 1], [0, 1], "k--", lw=0.7, alpha=0.5)
    ax.set_xlabel("Вероятность ложного доступа (FAR)")
    ax.set_ylabel("Вероятность верного приёма владельца (1 − FRR)")
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.legend(loc="lower right", fontsize=8)
    reporting.save_fig(fig, out / "login_roc.png")

    # Влияние числа эталонных вводов (рабочий метод).
    work = Method(policy.login_method)
    grid_rows = []
    grid_eer = []
    for n in n_grid:
        if any(len(data.enroll[p]) < n for p in pids):
            usable = [p for p in pids if len(data.enroll[p]) >= n]
        else:
            usable = pids
        grid_build = BuildConfig(methods=(work.value,), calibration_quantile=quant)
        scs = {p: common.login_scorer(data.enroll[p][:n], p, grid_build) for p in usable}
        per_part = {}
        for p in usable:
            gen = scs[p].scores(verify_mat[p], work)
            imp = np.concatenate([scs[p].scores(verify_mat[q], work) for q in usable if q != p])
            per_part[p] = (np.asarray(gen, float), np.asarray(imp, float))
        boot = metrics.bootstrap_eer(per_part, min(n_boot, 400), rng)
        grid_rows.append([n, len(usable), round(boot["eer"], 4),
                          round(boot["ci_low"], 4), round(boot["ci_high"], 4)])
        grid_eer.append(boot["eer"])
    reporting.save_csv(out / "login_n_reference.csv",
                       ["n_reference", "n_participants", "eer", "eer_ci_low", "eer_ci_high"],
                       grid_rows)
    fig, ax = reporting.figure(8.0)
    ax.plot(n_grid, grid_eer, "o-")
    ax.set_xlabel("Число эталонных вводов пароля при регистрации")
    ax.set_ylabel("EER")
    reporting.save_fig(fig, out / "login_n_reference.png")

    reporting.save_npz(out / "login_scores.npz", **{k: np.asarray(v) for k, v in roc_payload.items()})

    caps = reporting.Captions()
    caps.figure("login_roc.png", "ROC-кривые проверки входа по паролю для разных мер расстояния")
    caps.figure("login_n_reference.png",
                "Зависимость EER проверки входа от числа эталонных вводов пароля")
    caps.table("login_methods.csv", "Показатели проверки входа по паролю по мерам расстояния")
    caps.write(out / "figures.md")

    best = min(method_summaries.items(), key=lambda kv: kv[1]["eer"])
    summary = {
        "participants": len(pids),
        "n_reference_default": n_def,
        "dropped_password_reps": data.dropped,
        "methods": method_summaries,
        "best_method": best[0],
    }
    reporting.save_json(out / "summary.json", summary)
    write_env(out, NAME, cfg, input_hash(dataset.input_files),
              extra={"n_impostor_per_template": rows[0][9] if rows else 0})
    lines = [f"{r[0]}: EER={reporting.fmt_pct(r[1])} "
             f"[{reporting.fmt_pct(r[2])};{reporting.fmt_pct(r[3])}], "
             f"FAR@{policy.login_threshold}={reporting.fmt_pct(r[5])}, "
             f"FRR@{policy.login_threshold}={reporting.fmt_pct(r[6])}" for r in rows]
    reporting.write_markdown(
        out / "summary.md", "Эксперимент 2. Вход по паролю",
        [("Условия",
          f"Участников: {len(pids)}; шаблон — сессия {enroll_s} ({n_def} эталонных вводов), "
          f"проверка — сессия {verify_s}; чужие — остальные участники (пароль известен); "
          f"отброшено дефектных повторений: {data.dropped}. Рабочий порог "
          f"login_threshold = {policy.login_threshold}."),
         ("Результаты по методам", "\n".join(lines)),
         ("Вывод",
          f"Лучший по EER метод — {_METHOD_RU[best[0]]} (EER "
          f"{reporting.fmt_pct(method_summaries[best[0]]['eer'])}). Высокий FAR на рабочем "
          "пороге отражает слабость ритма при известном всем участникам пароле.")])
    return summary
