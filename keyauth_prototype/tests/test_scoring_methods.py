"""Метрики расстояния, ковариация со сжатием, оценка one-class SVM."""
import numpy as np
import pytest

from keyauth.model import Method
from keyauth.scoring.covariance import ledoit_wolf_shrinkage, shrunk_precision
from keyauth.scoring.methods import ModelParams, raw_distances
from keyauth.scoring.ocsvm import OcsvmEvaluator, fit_ocsvm

PARAMS = ModelParams(
    mean=np.array([0.10, 0.20]),
    std=np.array([0.02, 0.04]),
    mad=np.array([0.01, 0.02]),
    precision=np.array([[4.0, 0.0], [0.0, 1.0]]),
)
X = np.array([[0.12, 0.17]])   # отклонения +0.02 и -0.03


def test_scaled_manhattan_by_hand():
    # |0.02|/0.01 + |-0.03|/0.02 = 2 + 1.5
    assert raw_distances(PARAMS, X, Method.MANHATTAN_SCALED)[0] == pytest.approx(3.5)


def test_euclidean_by_hand():
    assert raw_distances(PARAMS, X, Method.EUCLIDEAN)[0] == pytest.approx(np.hypot(0.02, 0.03))


def test_mahalanobis_by_hand():
    # sqrt(4*0.02^2 + 1*0.03^2)
    expected = np.sqrt(4 * 0.02 ** 2 + 0.03 ** 2)
    assert raw_distances(PARAMS, X, Method.MAHALANOBIS)[0] == pytest.approx(expected)


def test_distance_zero_at_mean():
    for m in (Method.MANHATTAN_SCALED, Method.EUCLIDEAN, Method.MAHALANOBIS):
        assert raw_distances(PARAMS, PARAMS.mean[None, :], m)[0] == pytest.approx(0.0)


def test_batch_matches_single():
    rng = np.random.default_rng(1)
    xs = PARAMS.mean + rng.normal(0, 0.02, (5, 2))
    batch = raw_distances(PARAMS, xs, Method.MAHALANOBIS)
    single = [raw_distances(PARAMS, x[None, :], Method.MAHALANOBIS)[0] for x in xs]
    np.testing.assert_allclose(batch, single)


def test_ledoit_wolf_matches_sklearn():
    sk = pytest.importorskip("sklearn.covariance")
    rng = np.random.default_rng(2)
    x = rng.normal(size=(12, 28))           # n < p, как при регистрации пароля
    z = x - x.mean(axis=0)
    assert ledoit_wolf_shrinkage(z) == pytest.approx(sk.LedoitWolf().fit(x).shrinkage_)


def test_shrunk_precision_is_spd_when_n_less_than_p():
    rng = np.random.default_rng(3)
    x = rng.normal(0.1, 0.02, size=(12, 28))
    mean, std = x.mean(axis=0), x.std(axis=0, ddof=1)
    prec = shrunk_precision(x, mean, std, ridge=1e-6)
    np.testing.assert_allclose(prec, prec.T)
    assert np.all(np.linalg.eigvalsh(prec) > 0)


def test_ocsvm_numpy_eval_matches_sklearn():
    svm = pytest.importorskip("sklearn.svm")
    rng = np.random.default_rng(4)
    z = rng.normal(size=(20, 6))
    params = fit_ocsvm(z, nu=0.1, gamma=None)
    ref = svm.OneClassSVM(kernel="rbf", nu=0.1, gamma=1 / 6).fit(z)
    probe = rng.normal(size=(10, 6))
    ev = OcsvmEvaluator(params)
    np.testing.assert_allclose(ev.kernel_sum(probe), ref.score_samples(probe), rtol=1e-9)
    d = ev.dissimilarity(probe)
    assert np.all((d >= 0) & (d <= 1))
