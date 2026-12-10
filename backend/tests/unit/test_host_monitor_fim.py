"""FIM volume control in host_monitor: shallow scratch dirs + per-dir collapsing."""
import asyncio
import os
import time

import pytest

from app.models.endpoint_agent import EventSeverity
from app.services import host_monitor as hm


def _roots():
    plan = hm.fim_watch_plan()
    shallow = {hm._norm_dir(p) for p, rec in plan if not rec}
    recursive = {hm._norm_dir(p) for p, rec in plan if rec}
    return plan, shallow, recursive


def test_sensitive_paths_stay_recursive_and_scratch_is_shallow():
    plan, _s, _r = _roots()
    rec = {hm._norm_dir(p): r for p, r in plan}
    for p in ("/etc", os.path.expanduser("~/.ssh"), "/Library/LaunchDaemons",
              "/Library/LaunchAgents", os.path.expanduser("~/Library/LaunchAgents"),
              "/etc/sudoers.d"):
        assert rec[hm._norm_dir(p)] is True, p
    for p in ("/tmp", "/var/tmp", "/var/log"):
        assert rec[hm._norm_dir(p)] is False, p


def test_top_level_tmp_event_is_kept_and_subfolder_is_dropped():
    _p, shallow, recursive = _roots()
    tmp = hm._norm_dir("/tmp")
    assert hm.fim_path_allowed(f"{tmp}/payload.sh", shallow, recursive)
    assert hm.fim_path_allowed("/tmp/payload.sh", shallow, recursive)
    assert not hm.fim_path_allowed(f"{tmp}/wb_x/a/b.txt", shallow, recursive)
    assert not hm.fim_path_allowed("/tmp/wb_x/b.txt", shallow, recursive)
    # a directory dropped at the top level is itself an event
    assert hm.fim_path_allowed("/tmp/wb_x", shallow, recursive)


def test_recursive_sensitive_trees_keep_depth():
    _p, shallow, recursive = _roots()
    assert hm.fim_path_allowed("/etc/ssh/sshd_config.d/x.conf", shallow, recursive)
    assert hm.fim_path_allowed(os.path.expanduser("~/.ssh/keys/deep/authorized_keys"), shallow, recursive)
    assert hm.fim_path_allowed("/Library/LaunchDaemons/com.example.plist", shallow, recursive)


def test_exclude_prefix(monkeypatch):
    monkeypatch.setattr(hm, "FIM_EXCLUDE_PREFIXES", ("/tmp/ignored",))
    assert not hm.fim_path_allowed("/tmp/ignored_file")
    assert hm.fim_path_allowed("/tmp/kept")


def test_thousand_events_in_one_folder_collapse_to_few_rows():
    agg = hm.FimAggregator(max_events=20, window_s=10)
    stored = 0
    t = 1000.0
    for i in range(1000):
        if agg.admit(f"/tmp/wb_x/file{i}.txt", t + i * 0.005):  # 5 s of events
            stored += 1
    assert stored == 20
    summaries = agg.flush(t + 30)
    assert len(summaries) == 1
    assert summaries[0]["dir"] == "/tmp/wb_x" and summaries[0]["count"] == 980


def test_critical_events_are_never_collapsed():
    agg = hm.FimAggregator(max_events=1, window_s=10)
    for i in range(50):
        assert agg.admit(f"/tmp/bun_{i}", 1.0, critical=True)


def test_flush_waits_for_window_and_other_dirs_unaffected():
    agg = hm.FimAggregator(max_events=2, window_s=10)
    for i in range(5):
        agg.admit(f"/tmp/a/f{i}", 0.0)
    assert agg.admit("/tmp/b/f", 0.0)
    assert agg.flush(5.0) == []
    out = agg.flush(11.0)
    assert [(o["dir"], o["count"]) for o in out] == [("/tmp/a", 3)]


def test_severity_rules_unchanged_and_private_tmp_is_low():
    assert hm.fim_severity("/tmp/bun_abc") == EventSeverity.critical
    assert hm.fim_severity("/private/tmp/bun_abc") == EventSeverity.critical
    assert hm.fim_severity("/Users/x/.ssh/authorized_keys") == EventSeverity.critical
    assert hm.fim_severity("/etc/hosts") == EventSeverity.high
    assert hm.fim_severity("/tmp/payload.sh") == EventSeverity.low
    assert hm.fim_severity("/private/tmp/payload.sh") == EventSeverity.low


@pytest.mark.asyncio
async def test_consumer_stores_payload_and_collapses_burst(monkeypatch, tmp_path):
    """End to end through _fim_consumer with the DB layer stubbed."""
    stored = []

    mon = hm.HostMonitor()
    mon._running = True
    mon._fim_queue = asyncio.Queue()
    mon._fim_shallow = {hm._norm_dir("/tmp")}
    mon._fim_recursive = set()

    async def fake_store(kind, path, severity, is_dir, title=None, extra=None):
        stored.append((kind, path, title))

    monkeypatch.setattr(mon, "_store_fim", fake_store)

    await mon._fim_queue.put({"kind": "file_create", "path": "/tmp/payload.sh", "is_dir": False})
    for i in range(1000):
        await mon._fim_queue.put({"kind": "file_modify", "path": f"/tmp/wb_x/f{i}", "is_dir": False})
    for i in range(1000):
        await mon._fim_queue.put({"kind": "file_modify", "path": f"/tmp/wb_y/f{i}", "is_dir": False})

    task = asyncio.create_task(mon._fim_consumer())
    while not mon._fim_queue.empty():
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.05)
    mon._running = False
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass

    assert ("file_create", "/tmp/payload.sh", None) in stored
    # subfolder events never reach the DB at all when the watch is shallow
    assert len(stored) == 1


def test_real_observer_nonrecursive_ignores_subfolder(tmp_path):
    """The actual watchdog backend on this OS honours recursive=False (or the
    handler-side filter does)."""
    from watchdog.observers import Observer

    seen = []

    class H(hm._FIMHandler):
        def __init__(self):
            self._queue = None

        def _push(self, event, kind):
            seen.append(event.src_path)

    root = tmp_path / "scratch"
    sub = root / "sub"
    sub.mkdir(parents=True)
    obs = Observer()
    obs.schedule(H(), str(root), recursive=False)
    obs.start()
    try:
        time.sleep(0.5)
        (root / "top.txt").write_text("x")
        (sub / "deep.txt").write_text("x")
        time.sleep(1.5)
    finally:
        obs.stop()
        obs.join(timeout=3)

    shallow = {hm._norm_dir(str(root))}
    kept = [p for p in seen if hm.fim_path_allowed(p, shallow, set())]
    assert any(p.endswith("top.txt") for p in kept)
    assert not any(p.endswith("deep.txt") for p in kept)
