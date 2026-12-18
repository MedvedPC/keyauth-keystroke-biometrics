"""texts.json и конфигурация: проверка входных данных."""
import copy
import json

import pytest

from keycollect.config import CollectConfig
from keycollect.lab.config import LabConfig
from keycollect.texts import TextsError, load_texts, parse_texts


@pytest.fixture
def raw():
    from keycollect.texts import RESOURCES
    return json.loads((RESOURCES / "texts.json").read_bytes())


def dump(d) -> bytes:
    return json.dumps(d, ensure_ascii=False).encode("utf-8")


def test_bundled_texts_valid():
    t = load_texts()
    assert sorted(t.task_ids()) == ["C1", "C2", "C3", "C4", "R1", "R2", "R3", "R4"]
    assert [t.copy[s].role for s in (1, 2, 3, 4)] == ["template", "template", "test", "test"]
    assert all(len(t.copy[s].paragraphs) == 4 for s in (1, 2, 3, 4))
    assert all(1300 <= sum(map(len, t.copy[s].paragraphs)) <= 1600 for s in (1, 2, 3, 4))
    assert all(900 <= len(t.retell[s].text) <= 1100 for s in (1, 2, 3, 4))
    assert len(t.sha256) == 64


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(schema_version=2),
    lambda d: d.update(extra=1),
    lambda d: d["copy"].pop(),
    lambda d: d["copy"][1].update(session=1),
    lambda d: d["copy"][0].update(id="R1"),
    lambda d: d["copy"][0].update(role="other"),
    lambda d: d["copy"][0]["paragraphs"].__setitem__(0, "Ёжик в тумане."),
    lambda d: d["copy"][0]["paragraphs"].__setitem__(0, "Слово abc."),
    lambda d: d["retell"][0].update(text="Он сказал «да»."),
    lambda d: d["retell"][0].update(text="Тире — длинное."),
    lambda d: d["retell"][0].update(text="Два  пробела."),
    lambda d: d["copy"][0].update(paragraphs=[]),
    lambda d: d["copy"][0].update(paragraphs=["а" * 3000]),
    lambda d: d["warmup"].update(paragraphs="текст"),
    lambda d: d["retell"][2].update(role="template"),
    lambda d: d["copy"][0].update(session=True),
])
def test_invalid_texts_rejected(raw, mutate):
    d = copy.deepcopy(raw)
    mutate(d)
    with pytest.raises(TextsError):
        parse_texts(dump(d))


def test_texts_not_json():
    with pytest.raises(TextsError):
        parse_texts(b"\xff\xfe")
    with pytest.raises(TextsError):
        parse_texts(b"[]")
    with pytest.raises(TextsError):
        parse_texts(b" " * (300 * 1024))


def test_config_defaults_and_validation(other_pub):
    c = CollectConfig()
    assert c.copy_duration_s == 480 and c.retell_duration_s == 480
    assert c.read_max_s == 90 and c.retention_until == "2027-01-31"
    with pytest.raises(ValueError):
        c.public_key_bytes()
    assert len(CollectConfig(lab_public_key=other_pub).public_key_bytes()) == 32
    for bad in ({"copy_duration_s": 5}, {"read_min_s": 100, "read_max_s": 90},
                {"retention_until": "31.01.2027"}, {"lab_public_key": "!!"},
                {"lab_public_key": "AAAA"}, {"warmup_enabled": 1},
                {"capture_method": "hook"}, {"min_paragraph_fraction": 2},
                {"copy_grace_s": True}):
        with pytest.raises(ValueError):
            CollectConfig(**bad)
    with pytest.raises(ValueError):
        CollectConfig.from_dict({"unknown": 1})
    with pytest.raises(ValueError):
        CollectConfig.from_dict([1])


def test_config_file(tmp_path, other_pub):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"lab_public_key": other_pub, "copy_duration_s": 300}))
    assert CollectConfig.from_file(p).copy_duration_s == 300
    p.write_text(" " * 70000)
    with pytest.raises(ValueError):
        CollectConfig.from_file(p)


def test_lab_config(tmp_path):
    assert LabConfig().max_hold_ms == 3000
    for bad in ({"scrypt_n": 1000}, {"resume_gap_s": 1.0}, {"retention_until": "x"},
                {"max_hold_ms": 0}, {"keep_autorepeat": "yes"}):
        with pytest.raises(ValueError):
            LabConfig(**bad)
    p = tmp_path / "lab.json"
    p.write_text(json.dumps({"bogus": 1}))
    with pytest.raises(ValueError):
        LabConfig.from_file(p)


def test_sample_configs(other_pub):
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "config"
    d = json.loads((root / "keycollect_config.sample.json").read_text(encoding="utf-8"))
    with pytest.raises(ValueError):
        CollectConfig.from_dict(d)                    # заглушка вместо ключа не принимается
    d["lab_public_key"] = other_pub
    assert CollectConfig.from_dict(d) == CollectConfig(lab_public_key=other_pub)
    assert LabConfig.from_file(root / "lab_config.sample.json") == LabConfig()
