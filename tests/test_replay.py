from common.replay import ReplayWindow


def test_replay_window_accepts_in_order():
    win = ReplayWindow(8)
    for i in range(5):
        assert win.accept(i)


def test_replay_window_rejects_duplicates_and_old():
    win = ReplayWindow(4)
    assert win.accept(10)
    assert not win.accept(10)
    assert win.accept(11)
    assert win.accept(12)
    assert win.accept(13)
    assert not win.accept(9)  # too old
