"""Тесты синтеза векторов пароля и порогового правила (эксперимент 6)."""
import numpy as np

from keyauth.config import FeatureConfig
from keyauth.features import fixed_text

from keyexp.experiments import exp5_replay as r
from keyexp.experiments import exp6_guessing as g

L = 10


def test_synthetic_vector_matches_prototype():
    # Синтетический вектор из log-признаков должен совпадать с тем, что даёт
    # fixed_text.extract_repetition на восстановленных отметках времени.
    rng = np.random.default_rng(3)
    H = rng.uniform(0.07, 0.14, L)
    dd = rng.uniform(0.12, 0.25, L - 1)      # «нажатие→нажатие»
    logx = np.log(np.concatenate([H, dd]))[None, :]
    vec = g._to_login_vectors(logx)[0]

    down = np.concatenate([[0.0], np.cumsum(dd)])
    key_times = list(zip(down.tolist(), (down + H).tolist()))
    ref = fixed_text.extract_repetition(key_times, FeatureConfig(), L)
    assert np.allclose(vec, ref, atol=1e-9)


def test_score_ge_threshold():
    # s = 2^(-r) >= 0.5  <=>  r <= 1.
    r = np.array([0.0, 0.5, 1.0, 1.5, 2.0])
    mask = g.score_ge(r, 0.5)
    assert mask.tolist() == [True, True, True, False, False]


def test_vec_to_key_times_roundtrip():
    rng = np.random.default_rng(4)
    H = rng.uniform(0.07, 0.14, L)
    dd = rng.uniform(0.12, 0.25, L - 1)
    ud = dd - H[:-1]
    vec = np.concatenate([H, dd, ud])
    kt = r._vec_to_key_times(vec)
    assert len(kt) == L
    # Удержания и интервалы «нажатие→нажатие» восстановлены.
    holds = np.array([u - d for d, u in kt])
    ddr = np.array([kt[i + 1][0] - kt[i][0] for i in range(L - 1)])
    assert np.allclose(holds, H, atol=1e-9)
    assert np.allclose(ddr, dd, atol=1e-9)
