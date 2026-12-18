"""Проверка входных данных политики и шаблона (приходят извне)."""
import math

import pytest

from keyauth.model import Method, Policy, Template


def test_policy_defaults_valid_and_roundtrip():
    p = Policy()
    assert Policy.from_dict(p.to_dict()) == p


@pytest.mark.parametrize("field,value", [
    ("login_threshold", 0.0),
    ("login_threshold", 1.5),
    ("confidence_decay", 1.0),
    ("window_keystrokes", 1),
    ("version", 0),
    ("version", True),            # bool не принимается за целое
    ("login_method", "cosine"),
    ("replay_method", Method.OCSVM.value),   # мера SVM не годится для критерия повтора
    ("continuous_threshold", math.nan),
    ("continuous_threshold", "0.5"),
])
def test_policy_rejects_bad_values(field, value):
    d = Policy().to_dict()
    d[field] = value
    with pytest.raises(ValueError):
        Policy.from_dict(d)


def test_policy_rejects_unknown_field():
    d = Policy().to_dict()
    d["debug_accept_all"] = True
    with pytest.raises(ValueError):
        Policy.from_dict(d)


def _template_dict():
    return Template(
        user_id="S-1-5-21-1111111111-2222222222-3333333333-1001", station_id="ws1", mode="login",
        feature_order=["H0", "H1"], feature_mean=[0.1, 0.1],
        feature_std=[0.01, 0.01], feature_mad=[0.01, 0.01],
        calibration={"manhattan_scaled": {"d_ref": 1.0}},
    ).to_dict()


def test_template_valid_roundtrip():
    d = _template_dict()
    assert Template.from_dict(d).to_dict() == d


@pytest.mark.parametrize("patch", [
    {"feature_mean": [0.1]},                         # длина не совпадает
    {"feature_std": [0.01, 0.0]},                    # нулевой масштаб
    {"feature_mad": [0.01, math.inf]},
    {"mode": "admin"},
    {"user_id": ""},
    {"calibration": {}},
    {"calibration": {"cosine": {"d_ref": 1.0}}},
    {"calibration": {"mahalanobis": {"d_ref": 1.0}}},  # нет precision
    {"precision": [[1.0, 0.0]]},                       # не p x p
    {"ocsvm": {"gamma": 1.0}},                         # неполная модель
    {"extra_field": 1},
])
def test_template_rejects_bad_structure(patch):
    d = _template_dict()
    d.update(patch)
    with pytest.raises(ValueError):
        Template.from_dict(d)
