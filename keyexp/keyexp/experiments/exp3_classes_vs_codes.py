"""Эксперимент 3. Классы клавиш против кодов клавиш (свободный набор).

Оценка выполняется на уровне отдельных окон свободного набора (переписывание),
без накопления уверенности: шаблон — по окнам сессии обучения, проверка — по
непересекающимся окнам проверочной сессии; чужие — окна остальных участников.
Сравниваются два способа разметки событий (класс клавиши / физическая клавиша)
по EER и ROC при разных размерах окна. Признаки, построение шаблона и оценка —
одни и те же функции прототипа; отличается только разметка событий.
"""
from __future__ import annotations

import numpy as np

from keyauth.config import FeatureConfig
from keyauth.model.method import Method
from keyauth.model.policy import Policy
from keyauth.scoring.build import BuildConfig

from .. import metrics, modeling, reporting
from ..config import ExperimentConfig, write_env
from ..data import input_hash
from . import common

NAME = "exp3_classes_vs_codes"
_UNIT_RU = {"classes": "классы клавиш", "codes": "коды клавиш"}


def _verify_windows(dataset, pids, sessions, unit, size, cfg, task):
    return {p: common.continuous_windows(dataset, p, sessions, unit, size, size, cfg, task)
            for p in pids}


def run(cfg: ExperimentConfig, dataset) -> dict:
    out = cfg.out_dir(NAME)
    rng = cfg.rng(NAME)
    sec = cfg.section("classes_codes")
    proto = cfg.section("protocol")
    enroll_s = int(proto.get("enroll_session", 1))
    verify_s = int(proto.get("verify_session", 2))
    fp = common.FreeProtocol.from_config(cfg)
    sizes = [int(s) for s in sec.get("window_sizes", [20, 40, 80, 160])]
    methods = [Method(m) for m in sec.get("methods", ["manhattan_scaled", "euclidean"])]
    n_boot = int(sec.get("bootstrap", 500))
    policy = Policy()
    train_step = policy.window_step
    n_train = policy.training_window_count
    quant = float(cfg.section("build").get("calibration_quantile", 0.95))
    build_cfg = BuildConfig(methods=tuple(m.value for m in methods), calibration_quantile=quant)
    feat_cfg = FeatureConfig()
    pids = common.cap(cfg, [p for p in dataset.participants()
                            if common.has_sessions(dataset, p, fp)])

    units = ("classes", "codes") if getattr(dataset, "supports_codes", True) else ("classes",)
    rows = []
    roc_payload = {}
    eer_by = {}   # (unit, method) -> list over sizes
    for unit in units:
        for size in sizes:
            verify = _verify_windows(dataset, pids, fp.verify_sessions, unit, size, feat_cfg,
                                     fp.verify_task)
            templates = {}
            nfeat = []
            cover = []
            for p in pids:
                tmpl = common.build_continuous(dataset, p, fp.enroll_sessions, unit, size,
                                               train_step, feat_cfg, build_cfg, policy, n_train,
                                               task=fp.enroll_task)
                if tmpl is None or not verify[p]:
                    continue
                templates[p] = tmpl
                nfeat.append(len(tmpl.feature_order))
                order = set(tmpl.feature_order)
                for w in verify[p]:
                    cover.append(len(order & set(w)) / len(order))
            tpids = list(templates)
            if len(tpids) < 2:      # для оценки «свой/чужой» нужно хотя бы двое
                rows.append([unit, size, "-", "", "", "", 0.0, 0.0, len(tpids)])
                continue
            for m in methods:
                per_part = {}
                for p in tpids:
                    tmpl = templates[p]
                    sc = modeling.scorer(tmpl)
                    gen = sc.scores(modeling.window_matrix(verify[p], tmpl), m)
                    imp = np.concatenate([
                        sc.scores(modeling.window_matrix(verify[q], tmpl), m)
                        for q in tpids if q != p and verify[q]])
                    per_part[p] = (np.asarray(gen, float), np.asarray(imp, float))
                boot = metrics.bootstrap_eer(per_part, n_boot, rng)
                rows.append([unit, size, m.value, round(boot["eer"], 4),
                             round(boot["ci_low"], 4), round(boot["ci_high"], 4),
                             round(float(np.mean(nfeat)), 1), round(float(np.mean(cover)), 3),
                             len(tpids)])
                eer_by.setdefault((unit, m.value), []).append(boot["eer"])
                if size == 40:
                    gen_all = np.concatenate([per_part[p][0] for p in tpids])
                    imp_all = np.concatenate([per_part[p][1] for p in tpids])
                    roc = metrics.roc_eer(gen_all, imp_all)
                    roc_payload[f"{unit}_{m.value}_far"] = roc.far
                    roc_payload[f"{unit}_{m.value}_tar"] = roc.tar

    reporting.save_csv(out / "classes_vs_codes.csv",
                       ["unit", "window", "method", "eer", "eer_ci_low", "eer_ci_high",
                        "mean_features", "mean_coverage", "n_participants"], rows)

    work = policy.continuous_method
    fig, ax = reporting.figure(8.5)
    for unit in units:
        if (unit, work) not in eer_by:      # данных не хватило — кривой нет
            continue
        ax.plot(sizes, eer_by[(unit, work)], "o-", label=_UNIT_RU[unit])
    ax.set_xlabel("Размер окна, число нажатий")
    ax.set_ylabel("EER (окно свободного набора)")
    if eer_by:
        ax.legend()
    reporting.save_fig(fig, out / "eer_vs_window.png")

    fig, ax = reporting.figure(9.0)
    for unit in units:
        key = f"{unit}_{work}"
        if f"{key}_far" in roc_payload:
            ax.plot(roc_payload[f"{key}_far"], roc_payload[f"{key}_tar"], label=_UNIT_RU[unit])
    ax.plot([0, 1], [0, 1], "k--", lw=0.7, alpha=0.5)
    ax.set_xlabel("Вероятность ложного доступа (FAR)")
    ax.set_ylabel("Доля верного приёма владельца (1 − FRR)")
    ax.set_xlim(0, 1); ax.set_ylim(0, 1)
    if roc_payload:
        ax.legend(loc="lower right")
    reporting.save_fig(fig, out / "roc_window40.png")

    reporting.save_npz(out / "roc_window40.npz", **{k: np.asarray(v) for k, v in roc_payload.items()})

    caps = reporting.Captions()
    caps.figure("eer_vs_window.png",
                "EER окна свободного набора для разметки по классам и по кодам клавиш")
    caps.figure("roc_window40.png",
                "ROC окна свободного набора (размер 40) для классов и кодов клавиш")
    caps.table("classes_vs_codes.csv",
               "EER свободного набора: классы против кодов клавиш по размерам окна")
    caps.write(out / "figures.md")

    summary = {"participants": len(pids), "window_sizes": sizes,
               "working_method": work,
               "eer": {f"{u}@40": next((r[3] for r in rows if r[0] == u and r[1] == 40
                                        and r[2] == work), None) for u in units}}
    reporting.save_json(out / "summary.json", summary)
    write_env(out, NAME, cfg, input_hash(dataset.input_files))
    cls40 = summary["eer"].get("classes@40")
    cod40 = summary["eer"].get("codes@40")
    if cls40 is None and cod40 is None:
        reporting.write_markdown(
            out / "summary.md", "Эксперимент 3. Классы против кодов клавиш",
            [("Условия", f"Участников с сессиями протокола: {len(pids)}; {fp.describe()}."),
             ("Результат", "Эксперимент пропущен: данных недостаточно — нужны участники, "
                           "у которых есть и сессии шаблона, и сессии проверки.")])
        return summary
    reporting.write_markdown(
        out / "summary.md", "Эксперимент 3. Классы против кодов клавиш",
        [("Условия",
          f"Участников: {len(pids)}; {fp.describe()}; шаблон — первые {n_train} окон, "
          f"проверка — непересекающиеся окна; метод "
          f"{work}; разметка по классам и по кодам клавиш."),
         ("Результат (окно 40)",
          f"EER по классам: {reporting.fmt_pct(cls40) if cls40 else '—'}; "
          f"по кодам: {reporting.fmt_pct(cod40) if cod40 else '—'}. Детализация по "
          "размерам окна — в classes_vs_codes.csv."),
         ("Ограничение",
          "Выводы относятся к переписыванию (единственный режим KeyRecs); перенос на "
          "свободный набор проверяется перекрёстным экспериментом на собственных данных.")])
    return summary
