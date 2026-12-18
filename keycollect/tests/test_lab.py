"""Сторона экспериментатора: ключи, импорт пакетов, удаление, проверка, очистка."""
import datetime as dt
import json
import shutil

import pytest

from keycollect.codes import make_code
from keycollect.config import CollectConfig
from keycollect.crypto import IntegrityError
from keycollect.lab.keys import create_keyring, load_keyring
from keycollect.lab.registry import ImportRefused, LabStore
from conftest import PASS
from helpers import run_session


@pytest.fixture
def lab(tmp_path, lab_keys, lab_cfg):
    return LabStore(tmp_path / "lab", lab_keys, lab_cfg)


def enroll(lab, flow):
    code = lab.new_participant()
    lab.mark_consent(code.split("-")[0])
    assert flow.startup() == "new"
    flow.register(code, True, "external")
    return code.split("-")[0]


def test_keyring(tmp_path, lab_keys):
    k2 = load_keyring(tmp_path / "lab" / "keyring.json", PASS)
    assert k2.private_key == lab_keys.private_key and k2.data_key == lab_keys.data_key
    with pytest.raises(IntegrityError):
        load_keyring(tmp_path / "lab" / "keyring.json", "wrong-passphrase!")
    with pytest.raises(FileExistsError):
        create_keyring(tmp_path / "lab" / "keyring.json", PASS, 2 ** 14, 8, 1)
    with pytest.raises(ValueError):
        create_keyring(tmp_path / "k2.json", "short", 2 ** 14, 8, 1)
    doc = json.loads((tmp_path / "lab" / "keyring.json").read_text())
    doc["public_key"] = doc["public_key"][:-4] + "AAA="       # подмена открытого ключа
    (tmp_path / "k3.json").write_text(json.dumps(doc))
    with pytest.raises(IntegrityError):
        load_keyring(tmp_path / "k3.json", PASS)


def test_codes_sequence(lab):
    assert [lab.new_participant() for _ in range(3)] == [make_code(1), make_code(2), make_code(3)]


def test_mark_consent_accepts_code_or_id(lab):
    code = lab.new_participant()
    pid = code.split("-")[0]
    assert lab.mark_consent(code) == pid                    # полный код с контрольной цифрой
    assert lab.registry["participants"][pid]["consent_paper"]
    digits = code[1:3]
    wrong = f"P{digits}-{(int(code[-1]) + 1) % 10}"
    with pytest.raises(ValueError):                         # неверная контрольная цифра
        lab.mark_consent(wrong)
    with pytest.raises(ImportRefused):                      # участник не выдавался
        lab.mark_consent("P77")


def test_cli_consent_and_import_wildcard(lab, flow, lab_keys, lab_cfg, tmp_path, monkeypatch):
    from keycollect.lab import cli

    code = lab.new_participant()
    pid = code.split("-")[0]
    flow.startup()
    flow.register(code, True, "laptop")
    pkg = run_session(flow, 1)
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    shutil.copy2(pkg, inbox / pkg.name)
    monkeypatch.setenv("KEYCOLLECT_LAB_PASSPHRASE", PASS)
    lab_dir = str(lab.dir)
    assert cli.main(["--lab-dir", lab_dir, "consent-received", code]) == 0
    assert cli.main(["--lab-dir", lab_dir, "import", str(inbox / "*.kcpkg")]) == 0
    fresh = LabStore(tmp_path / "lab", lab_keys, lab_cfg)   # читаем реестр с диска
    assert sorted(fresh.registry["participants"][pid]["tasks"]) == ["1/C1", "1/R1"]
    assert fresh.verify() == []
    assert cli.main(["--lab-dir", lab_dir, "import", str(inbox / "*.nomatch")]) == 1


def test_import_session_and_verify(lab, flow):
    pid = enroll(lab, flow)
    pkg = run_session(flow, 1)
    res = lab.import_package(pkg, dt.date(2026, 10, 13))
    assert res.kind == "session" and sorted(res.imported) == ["1/C1", "1/R1"]
    assert lab.registry["participants"][pid]["keyboard"] == "external"
    import keycollect
    assert lab.registry["participants"][pid]["app_versions"]["1"] == keycollect.__version__
    entry = lab.read_task(pid, 1, "C1")
    assert entry["complete"] and entry["header"]["task"] == "C1"
    assert lab.verify() == []
    dup = lab.import_package(pkg, dt.date(2026, 10, 13))
    assert dup.skipped and not dup.imported
    log = (lab.dir / "actions.jsonl").read_text(encoding="utf-8")
    assert "Облака" not in log and "import_task" in log
    # хранилище экспериментатора зашифровано
    raw = (lab.dir / "data" / pid / "s1" / "C1.kce").read_bytes()
    assert "Облака".encode() not in raw


def test_import_refusals(lab, flow, tmp_path, cfg, other_pub):
    code = lab.new_participant()
    pid = code.split("-")[0]
    flow.startup()
    flow.register(code, True, "laptop")
    pkg = run_session(flow, 1)
    with pytest.raises(ImportRefused):                     # нет бумажного согласия
        lab.import_package(pkg, dt.date(2026, 10, 13))
    lab.mark_consent(pid)
    with pytest.raises(ImportRefused):                     # после срока хранения
        lab.import_package(pkg, dt.date(2027, 2, 1))
    data = bytearray(pkg.read_bytes())
    data[-30] ^= 1
    bad = tmp_path / "bad.kcpkg"
    bad.write_bytes(bytes(data))
    with pytest.raises(IntegrityError):
        lab.import_package(bad, dt.date(2026, 10, 13))
    hdr = pkg.read_bytes().replace(pid.encode(), b"P55", 1)   # подмена кода в заголовке
    bad.write_bytes(hdr)
    with pytest.raises((IntegrityError, ImportRefused)):
        lab.import_package(bad, dt.date(2026, 10, 13))


def test_token_mismatch_and_unknown(lab, flow, texts, fake_platform, tmp_path, cfg, wall):
    from keycollect.flow import CollectFlow
    from keycollect.platform_.fakes import FakeKeyProtector
    pid = enroll(lab, flow)
    lab.import_package(run_session(flow, 1), dt.date(2026, 10, 13))
    # другой профиль с тем же кодом (например, переустановка или подделка)
    fake_platform.data_dir = tmp_path / "other"
    fake_platform.protector = FakeKeyProtector()
    flow2 = CollectFlow(cfg, texts, fake_platform, flow.consent_sha256, now=wall)
    flow2.startup()
    flow2.register(make_code(int(pid[1:])), True, "laptop")
    pkg2 = run_session(flow2, 1)
    with pytest.raises(ImportRefused):
        lab.import_package(pkg2, dt.date(2026, 10, 13))
    # неизвестный участник
    fake_platform.data_dir = tmp_path / "third"
    flow3 = CollectFlow(cfg, texts, fake_platform, flow.consent_sha256, now=wall)
    flow3.startup()
    flow3.register(make_code(42), True, "laptop")
    with pytest.raises(ImportRefused):
        lab.import_package(run_session(flow3, 1), dt.date(2026, 10, 13))


def test_wrong_recipient_key(lab, flow, texts, fake_platform, cfg, other_pub, wall):
    from keycollect.flow import CollectFlow
    enroll(lab, flow)
    flow.cfg = CollectConfig(**{**cfg.to_dict(), "lab_public_key": other_pub})
    pkg = run_session(flow, 1)
    with pytest.raises(IntegrityError):
        lab.import_package(pkg, dt.date(2026, 10, 13))


def test_deletion_request_and_withdraw(lab, flow, wall):
    pid = enroll(lab, flow)
    lab.import_package(run_session(flow, 1), dt.date(2026, 10, 13))
    req = flow.delete_task(1, "R1")
    res = lab.import_package(req, dt.date(2026, 10, 13))
    assert res.deleted == ["1/R1"]
    assert not (lab.dir / "data" / pid / "s1" / "R1.kce").exists()
    wall.now += dt.timedelta(days=1)
    lab.import_package(run_session(flow, 2), dt.date(2026, 10, 14))
    req_all = flow.withdraw()
    res = lab.import_package(req_all, dt.date(2026, 10, 14))
    assert res.deleted == ["*"]
    p = lab.registry["participants"][pid]
    assert p["withdrawn"] and p["tasks"] == {} and not (lab.dir / "data" / pid).exists()


def test_reimport_keeps_complete_over_interrupted(lab, flow):
    pid = enroll(lab, flow)
    lab.import_package(run_session(flow, 1), dt.date(2026, 10, 13))
    before = lab.registry["participants"][pid]["tasks"]["1/C1"]["sha256"]
    # повторная отправка пакета той же сессии
    from keycollect.package import build_session_package
    pkg = build_session_package(flow.store, 1, flow.cfg.public_key_bytes(),
                                "2026-10-12T12:00:00+03:00", flow.cfg.max_package_bytes)
    lab.import_package(pkg, dt.date(2026, 10, 13))
    assert lab.registry["participants"][pid]["tasks"]["1/C1"]["sha256"] == before


def test_purge(lab, flow):
    enroll(lab, flow)
    lab.import_package(run_session(flow, 1), dt.date(2026, 10, 13))
    with pytest.raises(ImportRefused):
        lab.purge(dt.date(2026, 12, 1))
    lab.purge(dt.date(2027, 2, 1))
    assert not (lab.dir / "data").exists() and lab.registry["participants"] == {}
    assert (lab.dir / "actions.jsonl").exists()


def test_tampered_lab_task_detected(lab, flow):
    pid = enroll(lab, flow)
    lab.import_package(run_session(flow, 1), dt.date(2026, 10, 13))
    # подмена файла одного задания файлом другого обнаруживается (AD с адресом)
    a = lab.dir / "data" / pid / "s1" / "C1.kce"
    b = lab.dir / "data" / pid / "s1" / "R1.kce"
    a.write_bytes(b.read_bytes())
    assert lab.verify() == [f"{pid} 1/C1"]
