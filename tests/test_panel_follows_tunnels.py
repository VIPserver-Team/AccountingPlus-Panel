"""A Sanaei panel follows the tunnels of its own server, in Distance order: the Owner creates, enables, disables and moves tunnels, nothing is assigned per panel.

The behaviour is behind the Owner's switch (OFF until approved). These tests use the in-memory tunnel engines and panel of the policy tests: they prove the rule, the refusals and that
nothing moves while the switch is off. They do not prove a real route change on a real server (disposable-pair test T6).
"""
import json
import uuid

import pytest

from ng.models import AuditEvent, RasEndpoint, RasInboundRoute, Tunnel
from tests.test_sanaei_policy import w  # noqa: F401  (the One-Click world with two tunnels from this server)
from tests.test_tunnel_pool import fakes  # noqa: F401


def add_tunnel(w, name, distance, **over):
    """One more tunnel from the same server: a copy of the first with its own name, Distance and ports."""
    with w.app.state.sessions() as db:
        base = db.get(Tunnel, w.ids[0])
        cols = {c.key: getattr(base, c.key) for c in Tunnel.__table__.columns}
        cols.update(id=uuid.uuid4().hex, name=name, distance=distance, control_port=(base.control_port or 0) + 100 + distance, proxy_port=(base.proxy_port or 0) + 100 + distance, **over)
        db.add(Tunnel(**cols))
        db.commit()
        return cols["id"]


def candidates(w):
    return w.endpoint_row()["candidates"]


def switch(w, on):
    return w.http.put("/api/sanaei/auto-group", headers=w.auth, json={"enabled": on})


def test_the_switch_is_off_by_default_owner_only_and_audited(w):
    assert w.http.get("/api/sanaei/auto-group", headers=w.auth).json()["enabled"] is False
    operator = w.login("op", "op-password")
    assert w.http.put("/api/sanaei/auto-group", headers=operator, json={"enabled": True}).status_code in (401, 403)
    assert switch(w, True).json()["enabled"] is True and w.http.get("/api/sanaei/auto-group", headers=w.auth).json()["enabled"] is True
    with w.app.state.sessions() as db:
        assert [e for e in db.query(AuditEvent).all() if e.action == "sanaei.auto_group.switch"]


def test_with_the_switch_off_a_new_tunnel_changes_nothing(w):
    w.install()
    before = candidates(w)
    add_tunnel(w, "extra", 3)
    assert w.app.state.setup.refresh_followers() == [] and candidates(w) == before


def test_with_the_switch_on_the_panel_gets_a_new_tunnel_in_distance_order_and_its_routes_follow(w):
    w.install()
    first, second = w.ids
    switch(w, True)
    extra = add_tunnel(w, "extra", 1)                                    # Distance 1, ties with the first: by name
    assert w.app.state.setup.refresh_followers() == [w.endpoint]
    assert set(candidates(w)) == {first, second, extra}
    with w.app.state.sessions() as db:
        names = {t.id: (t.distance, t.name) for t in db.query(Tunnel).all()}
    assert candidates(w) == sorted(candidates(w), key=lambda i: names[i])                                   # always Distance, then name
    assert all(r[2] == candidates(w) for r in w.inbound_routes().values())                                   # the shared inbounds follow the same list
    assert w.endpoint_row()["tunnel"] == first                                                               # the failover pass moves the traffic, not this refresh
    assert w.app.state.setup.refresh_followers() == []                                                       # idempotent


def test_a_disabled_or_removed_tunnel_leaves_the_list_and_an_empty_pool_changes_nothing(w):
    w.install()
    first, second = w.ids
    switch(w, True)
    assert w.post(f"/api/tunnels/{second}/enabled", {"enabled": False}).status_code == 200
    w.app.state.setup.refresh_followers()
    assert candidates(w) == [first]
    with w.app.state.sessions() as db:
        db.get(Tunnel, first).enabled = 0
        db.commit()
    assert w.app.state.setup.refresh_followers() == [] and candidates(w) == [first]                         # nothing usable: the route stays where it is and fails closed, never direct


def test_a_distance_change_reorders_the_list(w):
    w.install()
    first, second = w.ids
    switch(w, True)
    with w.app.state.sessions() as db:
        db.get(Tunnel, first).distance, db.get(Tunnel, second).distance = 5, 1
        db.commit()
    w.app.state.setup.refresh_followers()
    assert candidates(w) == [second, first]


def test_a_panel_without_a_group_is_adopted_only_by_the_explicit_action_and_never_over_a_route_the_owner_chose(w):
    w.install()
    with w.app.state.sessions() as db:                                   # a panel that has no tunnel group (an existing panel, or one installed without tunnels)
        endpoint = db.get(RasEndpoint, w.endpoint)
        endpoint.route_mode, endpoint.route_tunnel_id, endpoint.route_candidates = "", None, ""
        db.query(RasInboundRoute).filter(RasInboundRoute.endpoint_id == w.endpoint).delete()
        db.commit()
    assert w.post(f"/api/ras/endpoint/{w.endpoint}/follow-tunnels").json()["detail"] == "auto_group_off"       # off: refused
    switch(w, True)
    assert w.app.state.setup.refresh_followers() == [] and candidates(w) == []                              # on: still not adopted by itself
    done = w.post(f"/api/ras/endpoint/{w.endpoint}/follow-tunnels")
    assert done.status_code == 200 and done.json()["tunnels"] == w.ids and done.json()["carrying"] == w.ids[0], done.text
    row = w.endpoint_row()
    assert (row["mode"], row["tunnel"], row["candidates"]) == ("TUNNEL", w.ids[0], w.ids)
    device = w.device()
    assert device["follows_server_tunnels"] is True and [t["id"] for t in device["server_tunnels"]] == w.ids
    with w.app.state.sessions() as db:
        endpoint = db.get(RasEndpoint, w.endpoint)
        endpoint.route_mode, endpoint.route_tunnel_id, endpoint.route_candidates = "TUNNEL", w.ids[1], ""   # the Owner's own single route
        db.commit()
    assert w.post(f"/api/ras/endpoint/{w.endpoint}/follow-tunnels").json()["detail"] == "manual_route_kept"
    assert w.device()["manual_route"] is True


def test_adoption_refuses_a_panel_with_no_server_or_no_usable_tunnel(w):
    w.install()
    switch(w, True)
    with w.app.state.sessions() as db:
        endpoint = db.get(RasEndpoint, w.endpoint)
        endpoint.route_mode, endpoint.route_tunnel_id, endpoint.route_candidates = "", None, ""
        for t in db.query(Tunnel).all():
            t.enabled = 0
        db.commit()
    assert w.post(f"/api/ras/endpoint/{w.endpoint}/follow-tunnels").json()["detail"] == "pool_empty"
    with w.app.state.sessions() as db:
        db.get(RasEndpoint, w.endpoint).ssh_server_id = None
        db.commit()
    assert w.post(f"/api/ras/endpoint/{w.endpoint}/follow-tunnels").json()["detail"] == "panel_has_no_server"
