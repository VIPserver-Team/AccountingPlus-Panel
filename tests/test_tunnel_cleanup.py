"""One-step removal of tunnels and servers: what it takes off the servers, what it only forgets, and what it refuses.
Fake hosts only; nothing here contacts a real server."""
import pytest

from ng.models import GroupEgress, RasEndpoint, RasRoute, ServerDomain, ServerSetup, Tunnel, TunnelServer
from tests.test_tunnels_service import EXI, SRC, World


@pytest.fixture
def w(monkeypatch):
    world = World()
    world.app.state.jobs.inline = True                       # the background job runs in the caller's thread
    return world


def two_applied(w, count=2):
    s = w.server("iran-1", SRC, "source")
    e = w.server("france-1", EXI, "exit")
    ids = []
    for index in range(count):
        name = f"egress-{index + 1}"
        made = w.post("/api/tunnels", {"name": name, "source_id": s, "exit_id": e})
        assert made.status_code == 200, made.text
        assert w.apply(made.json()["id"], name).json()["ok"] is True
        ids.append(made.json()["id"])
    return ids, s, e


def run(w, body, auth=None):
    started = w.post("/api/tunnels/cleanup", {"confirm": True, **body}, auth)
    assert started.status_code == 200, started.text
    job = w.http.get("/api/jobs/" + started.json()["id"], headers=w.auth).json()
    return job


def listing(w):
    return ([row["name"] for row in w.http.get("/api/tunnels", headers=w.auth).json()["items"]],
            [row["name"] for row in w.http.get("/api/tunnels/servers", headers=w.auth).json()["items"]])


def test_everything_goes_in_one_step_tunnels_off_both_servers_then_the_servers(w):
    ids, s, e = two_applied(w)
    assert w.src.files and w.exi.files
    preview = w.post("/api/tunnels/cleanup/preview", {"everything": True}).json()
    assert [t["name"] for t in preview["tunnels"]] == ["egress-1", "egress-2"] and [x["name"] for x in preview["servers"]] == ["france-1", "iran-1"]
    assert preview["blockers"] == [] and "remote_enabled" not in preview["gates"] and all(t["contacts_servers"] for t in preview["tunnels"])
    with w.app.state.sessions() as db:
        tokens = [db.get(Tunnel, i).token_ref for i in ids]
        db.add(GroupEgress(group_id="g1", position=0, tunnel_id=ids[0]))
        db.add(ServerDomain(server_id=s, domain="example.test"))
        db.add(ServerSetup(server_id=e, tunnel_id=ids[1]))
        db.commit()
    job = run(w, {"everything": True})
    assert job["state"] == "succeeded", job
    result = job["result"]
    assert result["ok"] is True and result["counts"] == {"tunnels_removed": 2, "servers_removed": 2, "not_done": 0, "left_on_servers": 0}
    assert {t["outcome"] for t in result["tunnels"]} == {"removed"}
    assert listing(w) == ([], [])
    assert not w.src.files and not w.exi.files                                               # only what each tunnel owned, and all of it
    secrets = w.app.state.tunnels.secrets
    assert all(token not in secrets.names() for token in tokens)
    with w.app.state.sessions() as db:
        assert not db.scalars(__import__("sqlalchemy").select(GroupEgress)).all()
        assert not db.scalars(__import__("sqlalchemy").select(ServerDomain)).all() and not db.scalars(__import__("sqlalchemy").select(ServerSetup)).all()
    audit = [row["action"] for row in w.http.get("/api/audit", headers=w.auth, params={"limit": 200}).json()["items"]]
    assert audit.count("tunnel.cleanup") == 2 and "tunnel.server.remove" in audit


def test_selected_tunnels_only_and_a_server_takes_its_tunnels_with_it(w):
    ids, s, e = two_applied(w)
    one = run(w, {"tunnel_ids": [ids[0]]})
    assert one["result"]["counts"]["tunnels_removed"] == 1 and one["result"]["servers"] == []
    assert listing(w) == (["egress-2"], ["france-1", "iran-1"]) and w.src.files and w.exi.files            # the other tunnel's files are untouched
    gone = run(w, {"server_ids": [s]})
    assert gone["state"] == "succeeded" and gone["result"]["servers"] == [{"name": "iran-1", "outcome": "removed", "reason": ""}]
    assert listing(w) == ([], ["france-1"]) and not w.src.files and not w.exi.files


def test_a_tunnel_that_never_reached_a_server_and_an_old_removed_one_are_only_records(w):
    s = w.server("iran-1", SRC, "source", approve=False)
    e = w.server("france-1", EXI, "exit", approve=False)
    planned = w.post("/api/tunnels", {"name": "never-applied", "source_id": s, "exit_id": e}).json()["id"]
    with w.app.state.sessions() as db:
        ghost = Tunnel(id="g" * 32, name="old-removed", engine="gost", source_id=s, exit_id=e, control_port=30001, proxy_port=40001, state="removed")
        db.add(ghost)
        db.commit()
    preview = w.post("/api/tunnels/cleanup/preview", {"everything": True}).json()
    assert [t["contacts_servers"] for t in preview["tunnels"]] == [False, False]
    job = run(w, {"everything": True})
    assert job["state"] == "succeeded" and {t["outcome"] for t in job["result"]["tunnels"]} == {"purged"}
    assert listing(w) == ([], []) and w.src.log == [] and w.exi.log == []                          # no server was contacted


def test_what_a_route_or_a_panel_still_uses_is_never_removed(w):
    ids, s, e = two_applied(w)
    with w.app.state.sessions() as db:
        db.add(RasRoute(id="r" * 32, assignment_id="a" * 32, mode="TUNNEL", tunnel_id=ids[0]))
        db.commit()
    preview = w.post("/api/tunnels/cleanup/preview", {"everything": True}).json()
    assert {"kind": "tunnel_in_use", "tunnel_id": ids[0], "tunnel": "egress-1", "routes": 1} in preview["blockers"]
    job = run(w, {"everything": True})
    assert job["state"] == "failed" and job["result"]["ok"] is False
    outcomes = {t["name"]: t["outcome"] for t in job["result"]["tunnels"]}
    assert outcomes == {"egress-1": "blocked", "egress-2": "removed"}                                 # the free one goes, the used one stays
    assert listing(w)[0] == ["egress-1"] and listing(w)[1] == ["france-1", "iran-1"]
    assert {x["reason"] for x in job["result"]["servers"]} == {"server_has_tunnels"}
    with w.app.state.sessions() as db:
        db.delete(db.get(RasRoute, "r" * 32))
        db.add(RasEndpoint(id="p" * 32, kind="sanaei", name="panel", ssh_server_id=s))
        db.commit()
    again = run(w, {"everything": True})
    assert listing(w) == ([], ["iran-1"])                                                             # the panel's server stays
    assert [(x["name"], x["reason"]) for x in again["result"]["servers"] if x["outcome"] == "kept"] == [("iran-1", "server_has_panel")]


def test_where_the_servers_cannot_be_reached_force_forgets_the_record_and_says_what_may_remain(w):
    ids, s, e = two_applied(w, 1)
    w.exi.down = True                                                                                  # the foreign server does not answer
    careful = run(w, {"tunnel_ids": ids, "force": False})
    assert careful["state"] == "failed" and careful["result"]["tunnels"][0]["outcome"] == "failed"
    assert listing(w)[0] == ["egress-1"]
    with w.app.state.sessions() as db:
        assert db.get(Tunnel, ids[0]).state == "failed"
    forced = run(w, {"tunnel_ids": ids, "force": True})
    result = forced["result"]
    assert result["tunnels"][0]["outcome"] == "record_only" and result["counts"]["left_on_servers"] == 1
    assert result["left_behind"][0]["tunnel"] == "egress-1" and set(result["left_behind"][0]["servers"]) == {"iran-1", "france-1"}
    assert listing(w)[0] == []


def test_records_only_and_a_server_without_approval_do_not_touch_the_servers(w):
    ids, s, e = two_applied(w, 2)
    before = (len(w.src.log), len(w.exi.log))
    only = run(w, {"tunnel_ids": [ids[0]], "remote": False})
    assert only["result"]["tunnels"][0]["outcome"] == "record_only" and (len(w.src.log), len(w.exi.log)) == before
    assert w.post(f"/api/tunnels/servers/{s}/revoke-writes").status_code == 200
    refused = run(w, {"tunnel_ids": [ids[1]], "force": False})
    assert refused["result"]["tunnels"][0] == {"name": "egress-2", "outcome": "failed", "reason": "write_not_approved"}
    assert (len(w.src.log), len(w.exi.log)) == before and listing(w)[0] == ["egress-2"]


def test_files_that_are_not_provably_ours_are_left_alone(w):
    ids, s, e = two_applied(w, 1)
    owner_file = next(path for path in w.exi.files if path.endswith("/owner"))
    w.exi.files[owner_file] = "someone-else"
    kept = run(w, {"tunnel_ids": ids, "force": False})
    assert kept["result"]["tunnels"][0]["reason"] == "egress_ownership_unproven" and w.src.files and w.exi.files
    forced = run(w, {"tunnel_ids": ids, "force": True})
    assert forced["result"]["tunnels"][0]["outcome"] == "record_only" and w.exi.files["" + owner_file] == "someone-else"      # still not touched


def test_only_the_owner_can_clean_up_and_it_needs_a_confirmation(w):
    ids, s, e = two_applied(w, 1)
    op = w.login("op", "op-password")
    assert w.post("/api/tunnels/cleanup", {"everything": True, "confirm": True}, op).status_code == 403
    assert w.post("/api/tunnels/cleanup/preview", {"everything": True}, op).status_code == 403
    assert w.post("/api/tunnels/cleanup", {"everything": True}).json()["detail"] == "confirmation_required"
    assert w.post("/api/tunnels/cleanup", {"tunnel_ids": ["nope"], "confirm": True}).json()["detail"] == "nothing_to_remove"
    assert listing(w) == (["egress-1"], ["france-1", "iran-1"])
    assert w.post("/api/tunnels/cleanup", {"everything": True, "confirm": True}).status_code == 200
    assert w.post("/api/tunnels/cleanup", {"everything": True, "confirm": True}).json()["detail"] == "nothing_to_remove"
