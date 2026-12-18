"""Синтетические данные для тестов слоя scoring (не реальные участники)."""
from __future__ import annotations

import numpy as np

from keyauth.config import FeatureConfig
from keyauth.events import KeyEvent
from keyauth.features import continuous
from keyauth.keyclasses import KeyClass

LETTER_CLASSES = [KeyClass.LEFT_TOP, KeyClass.RIGHT_TOP, KeyClass.LEFT_HOME,
                  KeyClass.RIGHT_HOME, KeyClass.LEFT_BOTTOM, KeyClass.RIGHT_BOTTOM,
                  KeyClass.SPACE]


def login_user(rng: np.random.Generator, length: int = 10):
    """Профиль пользователя для пароля: средние удержания и интервалы DD."""
    return rng.uniform(0.07, 0.14, length), rng.uniform(0.12, 0.30, length - 1)


def login_vectors(rng, profile, n: int, noise: float = 0.012) -> np.ndarray:
    """n позиционных векторов 3L-2 вокруг профиля (H, DD, UD = DD - H)."""
    holds_mu, dd_mu = profile
    out = []
    for _ in range(n):
        h = np.clip(holds_mu + rng.normal(0, noise, holds_mu.size), 0.02, None)
        dd = np.clip(dd_mu + rng.normal(0, noise * 2, dd_mu.size), 0.03, None)
        ud = dd - h[:-1]
        out.append(np.concatenate([h, dd, ud]))
    return np.array(out)


def typing_user(rng: np.random.Generator):
    """Профиль свободного набора: удержание по классу, интервал по паре классов."""
    k = len(LETTER_CLASSES)
    return rng.uniform(0.07, 0.14, k), rng.uniform(0.12, 0.30, (k, k))


def typing_events(rng, profile, n_keys: int, injected: bool = False) -> list[KeyEvent]:
    """Поток событий свободного набора по профилю."""
    hold_mu, dd_mu = profile
    seq = rng.integers(0, len(LETTER_CLASSES), n_keys)
    t = 0.0
    events = []
    prev = None
    for idx in seq:
        if prev is not None:
            t += max(0.03, dd_mu[prev, idx] + rng.normal(0, 0.025))
        hold = max(0.02, hold_mu[idx] + rng.normal(0, 0.012))
        kc = LETTER_CLASSES[idx]
        events.append(KeyEvent(kc, True, t, injected))
        events.append(KeyEvent(kc, False, t + hold, injected))
        prev = idx
    events.sort(key=lambda e: e.t)
    return events


def windows(rng, profile, count: int, size: int = 40, step: int = 10,
            cfg: FeatureConfig | None = None) -> list[dict]:
    """Признаки окон (extract_window) для count окон набора."""
    cfg = cfg or FeatureConfig()
    events = typing_events(rng, profile, size + step * (count - 1) + 1)
    out = [continuous.extract_window(w, cfg)
           for w in continuous.iter_windows(events, size, step)]
    return out[:count]


# --- Хелперы для тестов станционного слоя (инкремент 3) -------------------

from keyauth.protocol.messages import KeyMsg
from keyauth.scoring import BuildConfig, build_continuous_template, build_login_template

LIGHT_METHODS = ("manhattan_scaled", "euclidean")   # без sklearn
LIGHT_CFG = BuildConfig(methods=LIGHT_METHODS)


def login_key_times(rng, profile, noise: float = 0.012):
    """Чистое повторение пароля: список (t_down, t_up) по позициям."""
    holds_mu, dd_mu = profile
    t = 0.0
    out = []
    for i in range(holds_mu.size):
        if i:
            t += max(0.03, dd_mu[i - 1] + rng.normal(0, noise * 2))
        hold = max(0.03, holds_mu[i] + rng.normal(0, noise))
        out.append((t, t + hold))
    return out


def make_login_template(rng, profile, user="S-1-5-21-1111111111-2222222222-3333333333-1001", station="ws1", n=12, cfg=LIGHT_CFG):
    x = login_vectors(rng, profile, n)
    return build_login_template(user, station, x, cfg)


def make_continuous_template(rng, policy, profile, user="S-1-5-21-1111111111-2222222222-3333333333-1001", station="ws1",
                             count=50, cfg=LIGHT_CFG):
    ws = windows(rng, profile, count)
    return build_continuous_template(user, station, ws, cfg, policy)


def frames_from_events(events, frequency: int) -> list[bytes]:
    """Кадры канала агент–служба из потока событий (t в секундах -> тики)."""
    return [KeyMsg(int(e.key_class), e.is_down, e.injected,
                   int(e.t * frequency)).pack() for e in events]
