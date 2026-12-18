"""Предобработка датасета KeyRecs (Zenodo, doi:10.5281/zenodo.7886743, CC BY 4.0).

Скрипт приводит датасет к виду, удобному для экспериментов курсовой работы:

1. Свободный текст (free-text.csv). Строки датасета - это последовательные пары
   клавиш, где вторая клавиша строки совпадает с первой клавишей следующей.
   Из пар восстанавливается исходная последовательность нажатий: для каждой
   клавиши время нажатия и отпускания (мс от начала сессии) и удержание.
   Формат совпадает с тем, что даёт перехват клавиатуры в самой подсистеме,
   поэтому один и тот же модуль признаков работает и с KeyRecs, и с
   собственными данными.
   Важно: в датасете нажатия упорядочены по времени ОТПУСКАНИЯ клавиш, а не
   нажатия (например, Shift нажимается раньше буквы, но отпускается позже).
   Поле seq сохраняет исходный порядок, поле press_seq - порядок нажатий.
2. Фиксированный текст (fixed-text.csv) - позиционные признаки пароля
   (удержание H_i, интервалы DD_i и UD_i), как в датасете CMU.

Обработка дефектов:
- 13 пар строк, где клавиша «"» записана без экранирования и ломает CSV,
  восстанавливаются собственным разбором строки, а не отбрасываются: выброс
  строк разорвал бы цепочку и исказил последовательность;
- сессии короче порога (участник p004, 2-я сессия) исключаются;
- сессии с долей недостоверных удержаний выше порога (по умолчанию 20 %;
  участник p004, 1-я сессия) исключаются;
- нажатия с удержанием <= 0 (почти всегда 0 мс у Backspace, Shift, стрелок -
  по-видимому, события автоповтора при удержании клавиши) сохраняются в
  последовательности, но помечаются флагом hold_valid = 0 и не должны
  использоваться как признак удержания;
- нажатия с аномально долгим удержанием (> max_hold_ms, по умолчанию 3 с;
  доходит до минут у Meta, Alt, Control) - потерянное событие отпускания при
  переключении окна или ошибка сопоставления нажатия и отпускания в
  записывающей программе; они также помечаются hold_valid = 0, а время их
  нажатия считается недостоверным.

Для отбора участников по качеству записи формируется keyrecs_quality.csv
(доля недостоверных удержаний по сессиям).

Запуск:
    python keyrecs_preprocess.py --input-dir <каталог с CSV> --output-dir <каталог>
"""

import argparse
import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from symbol_keymap import OTHER, symbol_to_code

LOG = logging.getLogger("keyrecs")

# Поле клавиши: корректно экранированная строка в кавычках, одиночная
# неэкранированная кавычка (дефект датасета) или обычное значение без запятых.
_KEY = r'(?:"(?:[^"]|"")*"|"|[^,"]+)'
_NUM = r"(-?\d+(?:\.\d+)?)"
_LINE_RE = re.compile(
    rf"^(p\d+),(\d+),({_KEY}),({_KEY}),{_NUM},{_NUM},{_NUM},{_NUM},{_NUM},?\s*$"
)
# Завершающая строка сессии: последняя клавиша и её удержание, без пары.
_TERMINAL_RE = re.compile(rf"^(p\d+),(\d+),({_KEY}),,{_NUM},,,,,?\s*$")
_FREE_HEADER_PREFIX = "participant,session,key1,key2,"


@dataclass(frozen=True)
class Config:
    """Параметры предобработки (задаются из командной строки)."""

    input_dir: Path
    output_dir: Path
    min_session_keystrokes: int
    chain_tolerance_s: float
    max_hold_ms: int
    max_invalid_share: float


def _unquote_key(raw: str) -> str:
    """Снимает CSV-экранирование с поля клавиши.

    Одиночная кавычка - это неэкранированная клавиша «"» (дефект датасета).
    """
    if raw == '"':
        return '"'
    if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1].replace('""', '"')
    return raw


def read_free_text(path: Path) -> tuple[pd.DataFrame, int]:
    """Разбирает free-text.csv построчно, устойчиво к неэкранированной кавычке.

    Args:
        path: путь к free-text.csv.

    Последняя строка каждой сессии содержит только последнюю клавишу и её
    удержание (key2 и интервалы пусты); она сохраняется с key2 = None.

    Returns:
        Таблица пар клавиш и число строк, восстановленных из дефектного вида.

    Raises:
        ValueError: если заголовок не соответствует ожидаемому формату или
            строку не удалось разобрать.
    """
    text = path.read_text(encoding="utf-8")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if not lines or not lines[0].startswith(_FREE_HEADER_PREFIX):
        raise ValueError(f"Неожиданный заголовок в {path.name}: {lines[:1]}")

    rows = []
    repaired = 0
    for number, line in enumerate(lines[1:], start=2):
        if not line.strip():
            continue
        terminal = _TERMINAL_RE.match(line)
        if terminal is not None:
            participant, session, key1, hold = terminal.groups()
            rows.append((participant, int(session), _unquote_key(key1), None,
                         float(hold), np.nan, np.nan, np.nan, np.nan))
            continue
        match = _LINE_RE.match(line)
        if match is None:
            raise ValueError(f"Строка {number} не разобрана: {line!r}")
        participant, session, key1, key2, *values = match.groups()
        if key1 == '"' or key2 == '"':
            repaired += 1
        rows.append(
            (participant, int(session), _unquote_key(key1), _unquote_key(key2),
             *map(float, values))
        )
    columns = ["participant", "session", "key1", "key2",
               "hold1", "dd", "du", "ud", "uu"]
    return pd.DataFrame(rows, columns=columns), repaired


def check_chain(pairs: pd.DataFrame, tolerance_s: float) -> None:
    """Проверяет, что пары образуют непрерывную цепочку внутри каждой сессии.

    Вторая клавиша пары должна совпадать с первой клавишей следующей пары,
    а удержание второй клавиши (UU - UD) - с удержанием в следующей строке.

    Raises:
        ValueError: при нарушении цепочки.
    """
    grouped = pairs.groupby(["participant", "session"], sort=False)
    next_key = grouped["key1"].shift(-1)
    next_hold = grouped["hold1"].shift(-1)
    is_pair = pairs["key2"].notna()
    has_next = next_key.notna() & is_pair
    dangling = int((is_pair & next_key.isna()).sum())
    if dangling:
        LOG.warning("Сессий без завершающей строки: %d", dangling)

    key_breaks = int((pairs.loc[has_next, "key2"] != next_key[has_next]).sum())
    hold2 = pairs["uu"] - pairs["ud"]
    hold_breaks = int(((hold2 - next_hold).abs()[has_next] > tolerance_s).sum())
    if key_breaks or hold_breaks:
        raise ValueError(
            f"Цепочка пар нарушена: клавиши - {key_breaks}, удержания - {hold_breaks}"
        )


def pairs_to_keystrokes(rows: pd.DataFrame) -> pd.DataFrame:
    """Восстанавливает последовательность нажатий одной сессии из цепочки пар.

    Время нажатия первой клавиши принимается за 0; время нажатия каждой
    следующей клавиши = предыдущее + DD пары; отпускание = нажатие + удержание.
    Удержание последней клавиши берётся из завершающей строки сессии, а при её
    отсутствии - из последней пары как UU - UD.

    Args:
        rows: строки одной сессии в исходном порядке.

    Returns:
        Таблица нажатий: seq, key, t_down_ms, t_up_ms, hold_ms.

    Raises:
        ValueError: если завершающая строка стоит не в конце сессии.
    """
    terminal = rows["key2"].isna().to_numpy()
    if terminal[:-1].any():
        raise ValueError("Завершающая строка в середине сессии")
    pairs = rows[~terminal]
    if terminal[-1]:
        keys = list(rows["key1"])
        holds = rows["hold1"].to_numpy()
    else:
        keys = list(pairs["key1"]) + [pairs["key2"].iloc[-1]]
        holds = np.append(pairs["hold1"].to_numpy(),
                          pairs["uu"].iloc[-1] - pairs["ud"].iloc[-1])
    t_down = np.concatenate(([0.0], np.cumsum(pairs["dd"].to_numpy())))

    t_down_ms = np.rint(t_down * 1000).astype(np.int64)
    hold_ms = np.rint(holds * 1000).astype(np.int64)
    return pd.DataFrame({
        "seq": np.arange(len(keys), dtype=np.int64),
        "key": keys,
        "t_down_ms": t_down_ms,
        "t_up_ms": t_down_ms + hold_ms,
        "hold_ms": hold_ms,
    })


def build_keystrokes(pairs: pd.DataFrame, cfg: Config) -> tuple[pd.DataFrame, list]:
    """Строит таблицу нажатий по всем сессиям и отбрасывает короткие сессии.

    Returns:
        Таблица нажатий и список исключённых сессий с причиной.
    """
    parts = []
    excluded = []
    for (participant, session), group in pairs.groupby(
            ["participant", "session"], sort=True):
        n_keystrokes = int(group["key2"].notna().sum()) + 1
        if n_keystrokes < cfg.min_session_keystrokes:
            excluded.append({"participant": participant, "session": int(session),
                             "keystrokes": n_keystrokes,
                             "reason": f"< {cfg.min_session_keystrokes} нажатий"})
            continue
        ks = pairs_to_keystrokes(group)
        valid = (ks["hold_ms"] > 0) & (ks["hold_ms"] <= cfg.max_hold_ms)
        ks["hold_valid"] = valid.astype(np.int8)
        # Порядок нажатий: устойчивая сортировка по времени нажатия. Для нажатий
        # с недостоверным удержанием время нажатия неизвестно, поэтому они
        # ставятся по времени отпускания.
        order_key = ks["t_down_ms"].where(valid, ks["t_up_ms"])
        ks["press_seq"] = order_key.rank(method="first").astype(np.int64) - 1
        invalid_share = 1.0 - float(valid.mean())
        if invalid_share > cfg.max_invalid_share:
            excluded.append({"participant": participant, "session": int(session),
                             "keystrokes": n_keystrokes,
                             "reason": f"недостоверных удержаний {invalid_share:.0%}"})
            continue
        ks.insert(0, "session", int(session))
        ks.insert(0, "participant", participant)
        parts.append(ks)

    keystrokes = pd.concat(parts, ignore_index=True)
    keystrokes["code"] = keystrokes["key"].map(symbol_to_code)
    ordered = ["participant", "session", "seq", "press_seq", "key", "code",
               "t_down_ms", "t_up_ms", "hold_ms", "hold_valid"]
    return keystrokes[ordered], excluded


def preprocess_fixed(path: Path) -> tuple[pd.DataFrame, dict]:
    """Переводит fixed-text.csv в позиционные признаки пароля.

    Столбцы датасета имеют вид TYPE.a.b (TYPE - DU, DD, UD, UU); удержания -
    столбцы DU.a.a. Результат: H1..Hn, DD1..DD(n-1), UD1..UD(n-1) в секундах.
    Повторения с пропусками или удержанием <= 0 отбрасываются целиком.

    Returns:
        Таблица признаков и сводка для отчёта.

    Raises:
        ValueError: если число столбцов не согласуется с длиной пароля.
    """
    raw = pd.read_csv(path)
    raw.columns = [c.strip() for c in raw.columns]
    feature_cols = [c for c in raw.columns
                    if c not in ("participant", "session", "repetition", "total time")]

    holds, dds, uds, password = [], [], [], []
    for col in feature_cols:
        kind, key_a, key_b = col.split(".")[:3]
        if kind == "DU" and key_a == key_b:
            holds.append(col)
            password.append(key_a)
        elif kind == "DD":
            dds.append(col)
        elif kind == "UD":
            uds.append(col)
    if not (len(dds) == len(uds) == len(holds) - 1):
        raise ValueError(f"Несогласованные столбцы fixed-text: H={len(holds)}, "
                         f"DD={len(dds)}, UD={len(uds)}")

    out = raw[["participant", "session", "repetition"]].copy()
    for i, col in enumerate(holds, start=1):
        out[f"H{i}"] = raw[col]
    for i, (dd_col, ud_col) in enumerate(zip(dds, uds, strict=True), start=1):
        out[f"DD{i}"] = raw[dd_col]
        out[f"UD{i}"] = raw[ud_col]

    hold_cols = [f"H{i}" for i in range(1, len(holds) + 1)]
    invalid = out.isna().any(axis=1) | (out[hold_cols] <= 0).any(axis=1)
    summary = {
        "password": "".join(password),
        "rows_total": int(len(out)),
        "rows_dropped_invalid": int(invalid.sum()),
        "participants": int(out["participant"].nunique()),
    }
    return out[~invalid].reset_index(drop=True), summary


def quality_table(keystrokes: pd.DataFrame) -> pd.DataFrame:
    """Считает качество записи по сессиям: число нажатий и долю недостоверных."""
    grouped = keystrokes.groupby(["participant", "session"])
    table = grouped.agg(keystrokes=("seq", "size"),
                        hold_invalid_share=("hold_valid", lambda v: 1 - v.mean()))
    table["hold_invalid_share"] = table["hold_invalid_share"].round(4)
    return table.reset_index()


def summarize(pairs: pd.DataFrame, keystrokes: pd.DataFrame, repaired: int,
              excluded: list, max_hold_ms: int) -> dict:
    """Собирает сводку предобработки свободного текста для отчёта."""
    per_session = keystrokes.groupby(["participant", "session"]).size()
    return {
        "pairs_total": int(pairs["key2"].notna().sum()),
        "pairs_repaired_quote_key": repaired,
        "sessions_excluded": excluded,
        "participants_kept": int(keystrokes["participant"].nunique()),
        "participants_with_both_sessions": int(
            (keystrokes.groupby("participant")["session"].nunique() == 2).sum()),
        "keystrokes_total": int(len(keystrokes)),
        "keystrokes_per_session": {
            "min": int(per_session.min()), "median": int(per_session.median()),
            "max": int(per_session.max())},
        "hold_zero_or_negative_share": round(
            float((keystrokes["hold_ms"] <= 0).mean()), 4),
        "hold_too_long_share": round(
            float((keystrokes["hold_ms"] > max_hold_ms).mean()), 4),
        "max_hold_ms": max_hold_ms,
        "press_order_differs_share": round(
            float((keystrokes["seq"] != keystrokes["press_seq"]).mean()), 4),
        "code_other_share": round(float((keystrokes["code"] == OTHER).mean()), 4),
    }


def write_report(path: Path, free: dict, fixed: dict) -> None:
    """Пишет отчёт о предобработке в Markdown (для методики главы 3)."""
    excluded = "; ".join(f"{e['participant']} сессия {e['session']}: {e['reason']}"
                         for e in free["sessions_excluded"])
    kps = free["keystrokes_per_session"]
    lines = [
        "# Предобработка KeyRecs",
        "",
        "## Свободный текст",
        f"- Пар клавиш в исходном файле: {free['pairs_total']}",
        f"- Восстановлено строк с неэкранированной клавишей «\"»: "
        f"{free['pairs_repaired_quote_key']}",
        f"- Исключено сессий: {len(free['sessions_excluded'])}"
        + (f" ({excluded})" if excluded else ""),
        f"- Участников: {free['participants_kept']}, "
        f"из них с обеими сессиями: {free['participants_with_both_sessions']}",
        f"- Нажатий: {free['keystrokes_total']}; на сессию: мин. {kps['min']}, "
        f"медиана {kps['median']}, макс. {kps['max']}",
        f"- Доля нажатий с удержанием <= 0 (вероятно автоповтор): "
        f"{free['hold_zero_or_negative_share']:.2%}",
        f"- Доля нажатий с удержанием > {free['max_hold_ms']} мс "
        f"(потерянное отпускание): {free['hold_too_long_share']:.2%}",
        f"- Доля нажатий, у которых порядок нажатия отличается от порядка "
        f"отпускания: {free['press_order_differs_share']:.2%}",
        f"- Доля нажатий, отнесённых к клавише Other: {free['code_other_share']:.2%}",
        "",
        "## Фиксированный текст (пароль)",
        f"- Пароль: {fixed['password']}",
        f"- Участников: {fixed['participants']}",
        f"- Повторений: {fixed['rows_total']}, отброшено с дефектами: "
        f"{fixed['rows_dropped_invalid']}",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def parse_args() -> Config:
    """Читает параметры командной строки."""
    parser = argparse.ArgumentParser(description="Предобработка датасета KeyRecs")
    parser.add_argument("--input-dir", type=Path, required=True,
                        help="каталог с free-text.csv, fixed-text.csv, demographics.csv")
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="каталог для результатов")
    parser.add_argument("--min-session-keystrokes", type=int, default=500,
                        help="сессии короче исключаются (по умолчанию 500)")
    parser.add_argument("--chain-tolerance-s", type=float, default=0.002,
                        help="допуск проверки цепочки удержаний, с")
    parser.add_argument("--max-hold-ms", type=int, default=3000,
                        help="удержание длиннее считается недостоверным, мс")
    parser.add_argument("--max-invalid-share", type=float, default=0.2,
                        help="сессии с большей долей недостоверных удержаний исключаются")
    args = parser.parse_args()
    if args.min_session_keystrokes < 2:
        parser.error("--min-session-keystrokes должен быть не меньше 2")
    if args.chain_tolerance_s <= 0:
        parser.error("--chain-tolerance-s должен быть положительным")
    if args.max_hold_ms <= 0:
        parser.error("--max-hold-ms должен быть положительным")
    if not 0.0 < args.max_invalid_share <= 1.0:
        parser.error("--max-invalid-share должен быть в интервале (0; 1]")
    return Config(args.input_dir, args.output_dir, args.min_session_keystrokes,
                  args.chain_tolerance_s, args.max_hold_ms, args.max_invalid_share)


def main() -> None:
    """Точка входа: предобработка обоих файлов и запись результатов."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    cfg = parse_args()
    for name in ("free-text.csv", "fixed-text.csv", "demographics.csv"):
        if not (cfg.input_dir / name).is_file():
            raise FileNotFoundError(f"Нет файла {name} в {cfg.input_dir}")
    cfg.output_dir.mkdir(parents=True, exist_ok=True)

    pairs, repaired = read_free_text(cfg.input_dir / "free-text.csv")
    LOG.info("Прочитано строк: %d, восстановлено дефектных: %d", len(pairs), repaired)
    check_chain(pairs, cfg.chain_tolerance_s)
    LOG.info("Цепочка пар непрерывна во всех сессиях")

    keystrokes, excluded = build_keystrokes(pairs, cfg)
    keystrokes.to_csv(cfg.output_dir / "keyrecs_keystrokes.csv.gz", index=False)
    quality = quality_table(keystrokes)
    quality.to_csv(cfg.output_dir / "keyrecs_quality.csv", index=False)
    free_summary = summarize(pairs, keystrokes, repaired, excluded, cfg.max_hold_ms)

    fixed, fixed_summary = preprocess_fixed(cfg.input_dir / "fixed-text.csv")
    fixed.to_csv(cfg.output_dir / "keyrecs_fixed_features.csv", index=False)

    demographics = pd.read_csv(cfg.input_dir / "demographics.csv")
    demographics.to_csv(cfg.output_dir / "keyrecs_demographics.csv", index=False)

    summary = {"free_text": free_summary, "fixed_text": fixed_summary}
    (cfg.output_dir / "keyrecs_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    write_report(cfg.output_dir / "keyrecs_report.md", free_summary, fixed_summary)
    LOG.info("Готово: %s", cfg.output_dir)


if __name__ == "__main__":
    main()
