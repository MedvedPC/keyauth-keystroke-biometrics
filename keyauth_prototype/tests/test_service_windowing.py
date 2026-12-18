"""Потоковая нарезка окон совпадает с iter_windows на полном потоке."""
import numpy as np

from keyauth.events import KeyEvent
from keyauth.features.continuous import iter_windows
from keyauth.keyclasses import KeyClass
from keyauth.service import WindowSlicer

from synthetic import typing_events, typing_user


def _window_shapes(windows):
    return [(w[0].t, w[-1].t, len(w)) for w in windows]


def test_streaming_matches_batch():
    rng = np.random.default_rng(50)
    events = typing_events(rng, typing_user(rng), 200)
    batch = list(iter_windows(events, 40, 10))

    slicer = WindowSlicer(40, 10)
    streamed = []
    for e in events:                 # по одному событию, как с канала
        slicer.add([e])
        streamed.extend(slicer.pop())
    streamed.extend(slicer.flush())  # завершаем поток, как iter_windows на полном
    assert _window_shapes(streamed) == _window_shapes(batch)


def test_live_pop_leaves_tail_window_for_flush():
    import numpy as np
    from synthetic import typing_events, typing_user
    rng = np.random.default_rng(51)
    events = typing_events(rng, typing_user(rng), 120)
    slicer = WindowSlicer(40, 10)
    slicer.add(events)
    live = list(slicer.pop())        # без flush — только окна со следующим нажатием
    tail = list(slicer.flush())
    assert len(tail) >= 1            # хвостовое окно отдаётся только flush
    assert len(live) + len(tail) == len(list(iter_windows(events, 40, 10)))


def test_incomplete_tail_not_emitted():
    evs = [KeyEvent(KeyClass.SPACE, d, float(i)) for i, d in enumerate([True, False, True])]
    slicer = WindowSlicer(40, 10)
    slicer.add(evs)
    assert slicer.pop() == []        # меньше size нажатий


def test_clear_discards_pending_events():
    rng = np.random.default_rng(52)
    events = typing_events(rng, typing_user(rng), 120)
    slicer = WindowSlicer(40, 10)
    slicer.add(events)
    assert len(slicer.pop()) >= 1
    slicer.clear()
    assert slicer.pop() == []
    assert slicer.flush() == []
    # после сброса окно набирается заново с новых событий
    fresh = typing_events(rng, typing_user(rng), 60)
    slicer.add(fresh)
    assert len(slicer.pop()) >= 1
