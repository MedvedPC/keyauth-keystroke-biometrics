# keycollect — программа сбора данных клавиатурного почерка

Учебный проект (курсовая работа «Разработка и тестирование подсистемы непрерывной
биометрической аутентификации пользователей по клавиатурному почерку»). Отдельная от
прототипа keyauth программа для собственного набора данных: 10–15 участников, тексты
и порядок из `texts.json`, 3–4 сессии в разные дни.

Рамки: программа получает ввод **только из своего окна** (никаких глобальных хуков),
не работает скрыто, сбор — **только с согласия участника**. Коды клавиш и набранный
текст в инструменте сбора сохраняются осознанно (порядок исследования); гарантия
продукта keyauth — коды не хранятся — к инструменту сбора не относится и не меняется.

Версия 0.1.1. Прототип keyauth 0.5.0 не изменялся; он нужен только экспериментатору
для экспорта (а) и проверки совместимости.

## Как устроено

```
Участник (Windows, свой компьютер)                Экспериментатор
┌──────────────────────────────────────┐          ┌───────────────────────────────────┐
│ keycollect.exe (tkinter)             │          │ python -m keycollect.lab          │
│  окно задания ─ подклассирование ─┐  │          │  init: ключи X25519 + ключ данных │
│  WM_KEY*/WM_CHAR + QPC            │  │          │  new-participant: коды P07-3      │
│                 ▼                 │  │ .kcpkg   │  import: проверка, реестр         │
│  запись .kcr (AES-256-GCM,        │  ├─────────►│  verify / status                  │
│  ключ под DPAPI участника)        │  │ любым    │  export-keyauth  → формат (а)     │
│  пакет сессии → на ключ X25519    │  │ каналом  │  export-keyrecs  → формат (б)     │
│  экспериментатора                 │  │          │  check-export (модуль признаков)  │
└──────────────────────────────────────┘          │  delete-participant / purge       │
                                                  └───────────────────────────────────┘
```

| Модуль | Назначение |
|---|---|
| `keycollect.config` | Конфигурация участника (`CollectConfig`): длительности, лимиты, срок хранения, ключ экспериментатора |
| `keycollect.texts` | Загрузка и проверка `texts.json` (schema_version 1) |
| `keycollect.events` | Элементы записи: `RawKeyEvent` (VK, скан-код, расширенная, автоповтор, тики QPC), `CharEvent`, `Marker` |
| `keycollect.msgdecode` | Разбор `WM_KEYDOWN/KEYUP/SYSKEY*/CHAR` (`decode_key_message`) |
| `keycollect.platform_` | Интерфейсы платформы; `windows/` — `WindowsSubclassKeySource`, `WindowsClock` (QPC), `WindowsLayoutProbe`, `DpapiKeyProtector`; `tkcapture` — запасной захват `TkKeySource`; `fakes` — фейки для тестов |
| `keycollect.runner` | Ход заданий: `CopyRunner` (переписывание), `RetellRunner` (пересказ), активное время с паузой |
| `keycollect.recorder` | Буфер записи и сброс блоков (`Recorder`) |
| `keycollect.records` | Файл записи `.kcr`: заголовок + блоки AES-256-GCM (`RecordWriter`, `read_record`) |
| `keycollect.localstore` | Хранилище участника (`LocalStore`): ключ под DPAPI, профиль, задания, удаление, срок хранения |
| `keycollect.package` | Пакеты для экспериментатора (`build_session_package`, `build_deletion_request`, `open_package`) |
| `keycollect.plan` | План сессий и их доступность (`session_status`) |
| `keycollect.flow` | Ход сбора без интерфейса (`CollectFlow`, `TaskSession`) |
| `keycollect.ui.app` | Окно программы (`CollectApp`) |
| `keycollect.selftest` | Самопроверка захвата на целевой ОС |
| `keycollect.codes` | Коды участников с контрольной цифрой (`make_code`, `parse_code`) |
| `keycollect.crypto` | AES-256-GCM, X25519 + HKDF (`seal`/`unseal`), scrypt, подключи |
| `keycollect.lab.keys` | Связка ключей экспериментатора под паролем (`create_keyring`, `load_keyring`) |
| `keycollect.lab.registry` | Реестр, импорт, удаление, проверка, очистка (`LabStore`) |
| `keycollect.lab.export_keyauth` | Экспорт (а): `to_keyevents`, `export_keyauth`, `load_keyevents` |
| `keycollect.lab.export_keyrecs` | Экспорт (б): `keystroke_rows`, `export_keyrecs`, `read_encrypted_export` |
| `keycollect.lab.keymap` | Скан-код → физическая клавиша в нотации KeyRecs (`scan_to_keyrecs_code`) |
| `keycollect.lab.check` | Проверка экспорта (а) модулем признаков keyauth (`check_store`) |

## Захват клавиатуры и отметки времени

Интерфейс — tkinter, но tkinter не передаёт скан-код, бит расширенной клавиши и бит
автоповтора. Поэтому оконная процедура поля ввода и его родительских окон до окна
верхнего уровня подменяется своей (`SetWindowLongPtrW`, `GWLP_WNDPROC`) —
`WindowsSubclassKeySource`. В ней:

- отметка времени — `QueryPerformanceCounter` в момент обработки сообщения (не
  `GetMessageTime`/`event.time`: шаг ≈15,6 мс);
- из `WM_KEYDOWN/WM_KEYUP/WM_SYSKEYDOWN/WM_SYSKEYUP`: виртуальный код (wParam),
  скан-код (биты 16–23 lParam), признак расширенной клавиши (бит 24), автоповтор
  (бит 30 у нажатия); из `WM_CHAR` — символ;
- события пишутся, только пока поле ввода в фокусе Tk; сообщение затем передаётся
  исходной процедуре Tk;
- смена раскладки (`WM_INPUTLANGCHANGE`) — отметка в записи.

Это не хук: другие окна и программы не затрагиваются. Правило Semgrep
`keycollect-no-global-capture` запрещает `SetWindowsHookEx*`, Raw Input и опрос
клавиатуры в коде.

**Автоповтор** пишется флагом `repeat`; в экспорте (а) повторы по умолчанию
сохраняются (как их видит хук станции), их помечает `pair_events` прототипа.
**Потеря фокуса** (Alt+Tab, Win): таймер задания встаёт, на экране — просьба
вернуться; нажатия без отпускания ничем не дополняются (помечаются при извлечении
признаков как потерянное отпускание).

**Раскладка**: перед заданием проверяется, что включена русская раскладка (0x0419).
В ЙЦУКЕН виртуальные коды букв совпадают с позициями US QWERTY, поэтому
`keyauth.keyclasses.classify_vk` даёт классы по физической позиции, как хук станции;
буквы х, ъ, ж, э, б, ю, ё и «.», «,» стоят на OEM-клавишах и попадают в класс OTHER
(прототип не менялся). В экспорте (б) физическая клавиша определяется по скан-коду.

**Не проверено на Windows** (разработка велась на Linux): адаптеры
`platform_/windows/`. Логика подклассирования проверена тестами на поддельном
user32 (`tests/test_windows_capture.py`). Перед раздачей программы выполните
самопроверку на Windows (см. ниже); если она не пройдена — `"capture_method": "tk"`
(запасной захват без скан-кода и с автоповтором по повторному нажатию; способ
захвата записывается в каждую запись).

## Экспериментатор: подготовка

Требуется Python 3.11+ и архив прототипа keyauth 0.5.0.

```bash
python -m venv .venv && .venv\Scripts\activate        # Windows (Linux: source .venv/bin/activate)
pip install ./keyauth_prototype                          # прототип 0.5.0 — для экспорта (а)
pip install .[lab,dev]

# 1. Ключи (пароль не короче 12 символов; храните его отдельно от компьютера с данными)
python -m keycollect.lab --lab-dir lab init
#    -> открытый ключ и шаблон lab/participant_config.json

# 2. Коды участников (каждый код — на бланк согласия участника)
python -m keycollect.lab --lab-dir lab new-participant --count 15

# 3. Конфигурация участника: config/keycollect_config.sample.json с вашим lab_public_key
#    (или lab/participant_config.json — остальные параметры по умолчанию)

# 4. Самопроверка захвата на Windows (наберите фразу, подержите пробел, «Проверить»)
python -m keycollect --config keycollect_config.json selftest
```

Пароль связки ключей вводится при каждой команде или берётся из переменной
окружения `KEYCOLLECT_LAB_PASSPHRASE`.

### Сборка .exe для участников (на Windows)

```powershell
powershell -ExecutionPolicy Bypass -File packaging\build_exe.ps1 -Config keycollect_config.json
```

Результат — `dist\keycollect-0.1.0-win64.zip`: каталог с `keycollect.exe`
(PyInstaller, onedir) и `keycollect_config.json` рядом; скрипт печатает SHA-256
архива — сообщите его участникам. Сборка не подписана, антивирус может
предупреждать. Без сборки участник может запустить программу из Python:
`pip install .` и `python -m keycollect --config keycollect_config.json`.

## Участник: проведение сессии

Короткая инструкция для печати — `docs/participant_instruction.docx`, бланк
согласия — `docs/consent_form.docx` (текст согласия в программе —
`keycollect/resources/consent_ru.md`, версия 1).

1. Распаковать архив, запустить `keycollect.exe`. Программа работает с правами
   обычного пользователя, данные — в `%LOCALAPPDATA%\keycollect`.
2. Первый запуск: код участника (с бланка), текст согласия и отметка, тип клавиатуры.
3. Сессия 1 начинается с разминки (не записывается), далее в каждой сессии:
   - **переписывание** 8 мин: абзац сверху, поле ввода снизу, Enter — следующий абзац
     (абзац принимается, если набрано не меньше половины его длины); по истечении
     времени участник дописывает текущий абзац (не дольше 3 мин);
   - **пересказ**: чтение отрывка до 90 с (кнопка «Начать пересказ» — после 45 с),
     затем отрывок скрыт без возврата; набор 8 мин, затем участник дописывает
     предложение (точка, «!», «?» или кнопка «Завершить», не дольше 1 мин).
     С версии 0.1.1 есть **досрочное завершение**: после `retell_min_s` (180 с)
     набора и не менее `retell_min_chars` (150) символов кнопка
     «Завершить пересказ» становится доступной (нажимается дважды —
     подтверждение), в запись пишется отметка `finish_requested`.
   Сессия ≈17,5 мин. Следующая сессия доступна не раньше чем через 12 ч.
4. После сессии — файл `.kcpkg` в `%LOCALAPPDATA%\keycollect\outbox`; путь
   показывается на экране, его можно скопировать. Файл отправляется
   экспериментатору любым каналом: он зашифрован на ключ экспериментатора.

Видно участнику: абзац/отрывок, своё поле ввода, номер абзаца, оставшееся время с
точностью до минуты (на чтении — секунды), подсказки. Скрыто: скорость, ошибки,
отметки времени. Вставка из буфера и контекстное меню в поле ввода отключены.

**Мои данные** — набранный текст по заданиям и кнопка удаления задания. Если
задание уже отправлено, программа создаёт **запрос на удаление** (`.kcpkg`), его
нужно отправить экспериментатору. **Отзыв согласия** удаляет все локальные данные
(и, если что-то уже отправлено, оставляет запрос на удаление всех данных).
После 31.01.2027 программа сама удаляет свои данные при запуске.

**Сбой посреди задания** (закрытие, перезагрузка): данные сбрасываются на диск
каждые 2 с; при следующем запуске программа предлагает продолжить задание с места
остановки (с остатком времени; при пересказе отрывок повторно не показывается)
или начать заново.

## Экспериментатор: приём и экспорт

```bash
python -m keycollect.lab --lab-dir lab consent-received P07-5 # получен подписанный бланк (P07 тоже принимается)
python -m keycollect.lab --lab-dir lab import "inbox/*.kcpkg" # сессии и запросы; маска раскрывается программой
python -m keycollect.lab --lab-dir lab status
python -m keycollect.lab --lab-dir lab verify                 # AEAD и контрольные суммы
python -m keycollect.lab --lab-dir lab export-keyauth --out export/a
python -m keycollect.lab --lab-dir lab export-keyrecs --out export/own_keystrokes.csv.gz.kce
python -m keycollect.lab --lab-dir lab check-export
python -m keycollect.lab --lab-dir lab delete-participant P07
python -m keycollect.lab --lab-dir lab purge                  # после 31.01.2027 (или --force)
```

В `consent-received` и `delete-participant` можно указывать и полный код участника (`P07-5`), и идентификатор (`P07`); у кода проверяется контрольная цифра. В `import` маску (`inbox/*.kcpkg`) раскрывает сама программа — PowerShell и bash передают маску как есть, не раскрывая её.

Версия программы участника сохраняется в реестре по сессии
(`app_versions`) и выводится командой `status`: сбор может идти на разных
версиях, и в отчёте видно, какие сессии какой версией записаны.

Импорт отклоняет пакет, если: он повреждён или подменён; зашифрован не на этот
ключ; код не выдавался или участник отозвал согласие; не отмечен бумажный бланк;
токен профиля не совпадает с ранее принятым (другая установка программы с тем же
кодом); срок хранения истёк. Повторный импорт пакета ничего не меняет; прерванное
задание не заменяет уже принятое завершённое. Журнал `lab/actions.jsonl` содержит
только действия, коды участников и исходы.

### Экспорт (а) — формат прототипа keyauth

`export/a/<участник>_s<сессия>_<задание>.csv`: `key_class, is_down, t, injected` —
класс `keyauth.keyclasses.classify_vk(VK)`, 0/1, секунды от начала задания,
`injected = 0`. Кодов и текста нет. Сводка — `tasks.csv` (вид, роль, число событий,
сегменты, способ захвата, тип клавиатуры).

```python
from keycollect.lab.export_keyauth import load_keyevents
from keyauth.config import FeatureConfig
from keyauth.features.continuous import iter_windows, extract_window
events = load_keyevents("export/a/P07_s1_C1.csv")          # list[keyauth.events.KeyEvent]
vectors = [extract_window(w, FeatureConfig()) for w in iter_windows(events, 40, 10)]
```

Совместимость проверяется тестом `tests/test_exports.py`
(синтетические события → экспорт → признаки keyauth совпадают с расчётом напрямую)
и командой `check-export` на реальных данных (доли автоповтора, потерянных
отпусканий, класса OTHER, число окон).

После продолжения прерванного задания (новый сегмент; QPC мог начаться заново)
время сегмента сдвигается на `resume_gap_s` = 10 с после конца предыдущего: это
больше паузы 2 с модуля признаков, и пары через границу в признаки не входят.

### Экспорт (б) — коды клавиш, как в предобработке KeyRecs

Один файл на все задания. Первые столбцы — как `keyrecs_keystrokes.csv.gz` из
`keyrecs_preprocess.py`: `participant, session, seq, press_seq, key, code,
t_down_ms, t_up_ms, hold_ms, hold_valid`; дополнительно `task, kind, role,
key_class, repeat, t_down_us, t_up_us, segment`.

- одна строка — одно нажатие; `seq` — порядок по отпусканию (как строки KeyRecs),
  `press_seq` — по нажатию; времена — мс от первого нажатия задания;
- `code` — физическая клавиша по скан-коду в нотации `symbol_keymap.py`
  (`KeyA`, `Digit1`, `Semicolon`, `Shift`/`Control`/`Alt`/`Meta` без «лево/право»,
  цифры цифровой клавиатуры → `DigitN`, прочее → `Other`); в отличие от KeyRecs
  русские буквы получают позицию (`ж` → `Semicolon`), а не `Other`;
- `key` — набранный символ или имя клавиши (`Space`, `Shift`, `Backspace`…);
- `hold_valid = 0` при удержании ≤ 0 или > 3000 мс (`max_hold_ms`), у строк
  автоповтора и у нажатия без отпускания;
- `session` 1–4 и `kind` (copy/retell): для сравнения с KeyRecs брать `kind == "copy"`.

Столбец `key` содержит набранный текст, поэтому файл по умолчанию зашифрован
(AES-256-GCM, подключ экспериментатора). Чтение в скрипте эксперимента:

```python
import io, pandas as pd
from keycollect.lab.keys import load_keyring
from keycollect.lab.export_keyrecs import read_encrypted_export
keys = load_keyring("lab/keyring.json", passphrase)
df = pd.read_csv(io.BytesIO(read_encrypted_export("export/own_keystrokes.csv.gz.kce", keys)),
                 compression="gzip")
```

Открытый файл — только с `--plaintext`. Не открывайте его в табличном редакторе:
символы `=`, `-`, `+` в столбце `key` могут быть восприняты как формулы.

## Хранение и защита данных

| Где | Что | Защита |
|---|---|---|
| Участник: `key.bin` | ключ данных 256 бит | DPAPI учётной записи участника |
| Участник: `profile.kce` | код участника, токен профиля, отметка согласия (версия, SHA-256 текста, время), тип клавиатуры, состояние сессий, журнал удалений | AES-256-GCM |
| Участник: `tasks/s<N>/<ID>.kcr` | события и набранный текст задания | заголовок открыт (без текста и кодов), аутентифицирован; блоки AES-256-GCM, AD = SHA-256 заголовка, номер блока, флаг завершения |
| Пакет `.kcpkg` | записи сессии / запрос на удаление | X25519 + HKDF-SHA256 + AES-256-GCM на ключ экспериментатора; заголовок в AD |
| Экспериментатор: `keyring.json` | закрытый ключ X25519, ключ данных | AES-256-GCM, ключ из пароля (scrypt) |
| Экспериментатор: `registry.kce`, `data/…/*.kce` | реестр, задания | AES-256-GCM, AD = участник/сессия/задание; SHA-256 заданий в реестре |

ФИО в программе не хранится: связь «код — ФИО» — только на бумажном бланке.
Логирование событий, кодов и текста запрещено правилами Semgrep
(`.semgrep/keycollect-privacy.yml`); запись в файлы разрешена только модулям
хранения и экспорта. Срок хранения — до 31.01.2027 (`retention_until`): у участника
данные удаляются автоматически, у экспериментатора — командой `purge`, импорт после
срока отклоняется.

## Конфигурация участника (`keycollect_config.json`)

| Параметр | По умолчанию | Смысл |
|---|---|---|
| `lab_public_key` | — | открытый ключ X25519 экспериментатора (обязателен) |
| `copy_duration_s`, `copy_grace_s` | 480, 180 | переписывание и дописывание абзаца, с |
| `min_paragraph_fraction` | 0,5 | доля длины абзаца, после которой Enter принимается |
| `read_min_s`, `read_max_s` | 45, 90 | чтение отрывка: кнопка доступна / отрывок скрывается, с |
| `retell_duration_s`, `retell_grace_s` | 480, 60 | пересказ и дописывание предложения, с |
| `retell_min_s`, `retell_min_chars` | 180, 150 | досрочное завершение пересказа: не раньше, с / не меньше символов |
| `warmup_enabled` | true | разминка перед первой сессией |
| `sessions_total`, `min_hours_between_sessions` | 4, 12 | число сессий и интервал между ними |
| `flush_interval_s`, `flush_max_events` | 2, 64 | сброс блока на диск |
| `max_events_per_task`, `max_paragraph_chars` | 60000, 5000 | лимиты записи |
| `max_record_bytes`, `max_package_bytes` | 32 МиБ, 64 МиБ | лимиты файлов |
| `required_layout_lang` | 1049 (0x0419) | требуемая раскладка |
| `capture_method` | subclass | `subclass` или запасной `tk` |
| `pause_on_focus_loss` | true | пауза таймера при потере фокуса |
| `retention_until` | 2027-01-31 | срок хранения данных |
| `data_dir`, `texts_path`, `consent_path` | пусто | иной каталог данных / тексты / текст согласия |
| `allow_non_windows_dev` | false | режим разработки вне Windows (не для сбора) |

Конфигурация экспериментатора — `config/lab_config.sample.json`
(`max_hold_ms`, `resume_gap_s`, `keep_autorepeat`, параметры scrypt, срок хранения,
`require_paper_consent`).

## Тесты и сканирование

```bash
pip install ./keyauth_prototype && pip install .[lab,dev]
python -m pytest            # на Linux тесты окна — под xvfb-run: xvfb-run -a python -m pytest
```

88 тестов на синтетических событиях (раскладка ЙЦУКЕН, Shift, автоповтор, потерянные
отпускания) с фейками платформы. Отчёты сканеров «до/после» — `reports/scan_before`,
`reports/scan_after` (Bandit, Semgrep с правилами semgrep-rules и правилами проекта,
pip-audit).
