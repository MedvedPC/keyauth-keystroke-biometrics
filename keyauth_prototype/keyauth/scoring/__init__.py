"""Оценка подлинности: метрики, one-class SVM, построение шаблона,
пороговое правило, накопление уверенности, детектор атаки повтором.

Построение шаблона (build) выполняется на сервере и для one-class SVM требует
scikit-learn; оценка (decision, methods) на станции использует только numpy.
"""
from .build import BuildConfig, build_continuous_template, build_login_template
from .replay import RecentVectorsGuard
from .decision import (
    ConfidenceTracker,
    ContinuousScorer,
    LoginOutcome,
    LoginResult,
    TemplateScorer,
    WindowResult,
    WindowVerdict,
    score_from_normalized,
    verify_login,
)

__all__ = [
    "BuildConfig", "build_login_template", "build_continuous_template",
    "TemplateScorer", "verify_login", "LoginOutcome", "LoginResult",
    "ConfidenceTracker", "ContinuousScorer", "WindowResult", "WindowVerdict",
    "score_from_normalized", "RecentVectorsGuard",
]
