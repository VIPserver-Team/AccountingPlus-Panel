"""Contract checks for the opt-in single-assignment Xray process controller."""
import json
import sys
import uuid

import pytest

from ng.ras import isolated_xray


@pytest.fixture
def pilot(tmp_path):
    binding = {key: uuid.uuid4().hex for key in ("panel_id", "customer_id", "assignment_id")}
    return isolated_xray.Pilot(tmp_path, {
        "binding": binding,
        "binary": sys.executable,
        "port": 26001,
        "stats_port": 26002,
        "credential": str(uuid.uuid4()),
        "lab_echo": 26003,
    })


def test_ambiguous_binding_cannot_trigger_a_process_operation(pilot, monkeypatch):
    def unexpected():
        pytest.fail("A request for another assignment must not reach process control")
    monkeypatch.setattr(pilot, "_observe", unexpected)
    monkeypatch.setattr(pilot, "_stop", unexpected)
    before = pilot.state_path.read_bytes()
    result = pilot.handle({"action": "reconcile", "binding": {**pilot.binding, "customer_id": uuid.uuid4().hex},
                           "enabled": False, "expiry_ms": 0})
    assert result == {"ok": False}
    assert pilot.state_path.read_bytes() == before


def test_stale_scheduler_approval_is_persisted_off_before_termination(pilot, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(isolated_xray.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(pilot, "_observe", lambda: (True, False))
    stops = []

    def checked_stop():
        stops.append(json.loads(pilot.state_path.read_bytes())["enabled"])
        return True

    monkeypatch.setattr(pilot, "_stop", checked_stop)
    pilot.handle({"action": "reconcile", "binding": pilot.binding, "enabled": True, "expiry_ms": 0})
    now[0] += isolated_xray.MAX_APPROVAL_AGE_SECONDS - 1
    pilot.enforce_deadlines()
    assert not stops
    now[0] += 1
    pilot.enforce_deadlines()
    pilot.enforce_deadlines()
    assert stops == [False]


def test_known_policy_block_still_stops_the_verified_child_during_a_stats_failure(pilot, monkeypatch):
    def failed_stats():
        raise ValueError("test_stats_unavailable")

    monkeypatch.setattr(pilot, "_observe", failed_stats)
    monkeypatch.setattr(pilot, "_owned", lambda: True)
    stops = []

    def checked_stop():
        stops.append(json.loads(pilot.state_path.read_bytes())["enabled"])
        return True

    monkeypatch.setattr(pilot, "_stop", checked_stop)
    result = pilot.handle({"action": "reconcile", "binding": pilot.binding, "enabled": False, "expiry_ms": 0})
    assert stops == [False]
    assert result["changed"] and not result["enabled"] and not result["accounting_complete"]
