"""Group quota and protocol policy. Remote panels stay on the fake transport."""
import json

from fastapi.testclient import TestClient
from sqlalchemy import select, text

from ng.api.app import create_app
from ng.domain.policy import POLICY_PROTOCOLS
from ng.models import Admin, Customer, Group, RasAssignment
from ng.radius.service import AuthRequest
from tests.test_service_assignments import Panel


def _owner():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    return http, auth, app


def _isp(http, auth, name, protocols):
    return http.post("/api/resellers", headers=auth, json={
        "name": name, "max_session_cap": 4, "allowed_protocols": protocols,
    }).json()["id"]


def test_new_group_is_unlimited_and_inherits_supported_protocols():
    http, auth, app = _owner()
    reseller = _isp(http, auth, "root", list(POLICY_PROTOCOLS))
    created = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller, "name": "open", "session_cap": 1,
    })
    assert created.status_code == 200
    row = http.get("/api/groups", headers=auth).json()["items"][0]
    assert row["quota_mode"] == "unlimited"
    assert row["traffic_quota_bytes"] is None
    assert set(json.loads(row["protocols"])) == set(POLICY_PROTOCOLS)
    explicit = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller, "name": "classic", "session_cap": 1,
        "protocols": ["sstp"], "traffic_quota_bytes": 5000,
    }).json()
    stored = next(item for item in http.get("/api/groups", headers=auth).json()["items"] if item["id"] == explicit["id"])
    assert stored["quota_mode"] == "limited" and stored["traffic_quota_bytes"] == 5000
    assert json.loads(stored["protocols"]) == ["sstp"]
    with app.state.sessions() as db:
        legacy = db.get(Group, stored["id"])
        legacy.quota_mode = None
        db.commit()
    again = http.get("/api/groups", headers=auth).json()["items"]
    legacy_row = next(item for item in again if item["id"] == explicit["id"])
    assert legacy_row["quota_mode"] is None and legacy_row["traffic_quota_bytes"] == 5000


def test_user_override_beats_the_group_and_inherit_is_not_unlimited():
    http, auth, app = _owner()
    reseller = _isp(http, auth, "root", ["sstp", "l2tp"])
    limited = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller, "name": "capped", "session_cap": 2,
        "protocols": ["sstp", "l2tp"], "traffic_quota_bytes": 5000,
    }).json()["id"]
    open_group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller, "name": "open", "session_cap": 2, "protocols": ["sstp"],
    }).json()["id"]
    inherit = http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller, "group_id": limited, "username": "inherit", "password": "1",
    }).json()
    opened = http.post("/api/customers", headers=auth, json={"reseller_id": reseller, "group_id": limited, "username": "opened", "password": "1"}).json()
    capped = http.post("/api/customers", headers=auth, json={"reseller_id": reseller, "group_id": open_group, "username": "capped", "password": "1"}).json()
    # a per-customer value is set AFTER creation (a create-time override is refused)
    assert http.post("/api/customers", headers=auth, json={"reseller_id": reseller, "group_id": limited, "username": "refused", "password": "1", "quota_mode": "unlimited"}).status_code == 400
    assert http.post("/api/customers/" + opened["id"], headers=auth, json={"quota_mode": "unlimited"}).status_code == 200
    assert http.post("/api/customers/" + capped["id"], headers=auth, json={"quota_mode": "limited", "traffic_quota_bytes": 50}).status_code == 200
    view = http.get("/api/customers/" + inherit["id"], headers=auth).json()
    assert view["user_quota_mode"] == "inherit"
    assert view["group_quota_mode"] == "limited"
    assert view["effective_quota_bytes"] == 5000
    assert http.get("/api/customers/" + opened["id"], headers=auth).json()["effective_quota_bytes"] is None
    assert http.get("/api/customers/" + capped["id"], headers=auth).json()["effective_quota_bytes"] == 50
    http.post("/api/groups/" + limited, headers=auth, json={"quota_mode": "limited", "traffic_quota_bytes": 8000})
    assert http.get("/api/customers/" + inherit["id"], headers=auth).json()["effective_quota_bytes"] == 8000
    assert http.get("/api/customers/" + opened["id"], headers=auth).json()["effective_quota_bytes"] is None
    http.post("/api/nas", headers=auth, json={
        "name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10",
        "shared_secret": "nextgen-radius-secret",
    })

    def admit(username, protocol):
        return app.state.policy.authorize(AuthRequest(
            username=username, auth_type="pap", nas_ip="203.0.113.10", password="1",
            acct_session_id=username + (protocol or "none"), calling_station_id="198.51.100.10",
            protocol=protocol,
        ))

    assert admit("inherit", "l2tp")["decision"] == "accept"
    denied = admit("inherit", None)
    assert denied["decision"] == "accept"
    blocked = admit("capped", "l2tp")
    assert blocked["decision"] == "reject" and blocked["reason"] == "protocol_denied"


def test_excluded_protocol_is_not_provisioned_or_deleted():
    http, auth, app = _owner()
    reseller = _isp(http, auth, "root", list(POLICY_PROTOCOLS))
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller, "name": "mixed", "session_cap": 2,
        "protocols": ["sstp", "vless"],
    }).json()["id"]
    other = _isp(http, auth, "other", list(POLICY_PROTOCOLS))
    other_group = http.post("/api/groups", headers=auth, json={
        "reseller_id": other, "name": "other", "session_cap": 1, "protocols": ["vless"],
    }).json()["id"]
    customer = http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller, "group_id": group, "username": "alice", "password": "1",
    }).json()
    foreign = http.post("/api/customers", headers=auth, json={
        "reseller_id": other, "group_id": other_group, "username": "bob", "password": "1",
    }).json()
    endpoint = http.post("/api/ras", headers=auth, json={
        "kind": "sanaei", "name": "panel", "endpoint": "https://panel.example",
        "username": "panel", "password": "panel-secret",
    }).json()["id"]
    panel = Panel()
    app.state.ras.transport_for = lambda _endpoint: panel
    refused = http.post("/api/ras/endpoint/" + endpoint + "/assignments", headers=auth, json={
        "customer_id": customer["id"], "protocol": "shadowsocks",
    })
    assert refused.status_code == 400 and refused.json()["detail"] == "protocol_excluded"
    assert panel.inbounds == []
    first = http.post("/api/ras/endpoint/" + endpoint + "/assignments", headers=auth, json={
        "customer_id": customer["id"], "protocol": "vless",
    })
    second = http.post("/api/ras/endpoint/" + endpoint + "/assignments", headers=auth, json={
        "customer_id": customer["id"], "protocol": "vless",
    })
    assert first.status_code == 200 and second.json()["id"] == first.json()["id"]
    synced = http.post("/api/ras/endpoint/" + endpoint + "/sync", headers=auth)
    assert synced.json()["ok"] is True and synced.json()["live_qualified"] is False
    assert synced.json()["results"][0]["quota"]["remote_enforced"] is False
    assert len(panel.inbounds) == 1
    with app.state.sessions() as db:
        owner = db.scalar(select(Admin).where(Admin.username == "owner"))
        db.expunge(owner)
    app.state.directory.save_admin(
        owner, "shop", "shop-password", "reseller_admin", reseller_id=other, grants=[("ras.read", ""), ("customers.read", ""), ("customers.edit", "")])
    shop = http.post("/api/login", json={"username": "shop", "password": "shop-password"}).json()["token"]
    shop_headers = {"Authorization": "Bearer " + shop}
    path = "/api/ras/endpoint/" + endpoint + "/assignments"
    blocked = http.post(path, headers=shop_headers, json={"customer_id": foreign["id"], "protocol": "vless"})
    assert blocked.status_code == 403

    with app.state.sessions() as db:
        administrator = db.scalar(select(Admin.id).where(Admin.username == "shop"))
    assert http.post(f"/api/admins/{administrator}/grants", headers=auth, json={"grants": [
        {"name": "servers.read"}, {"name": "customers.read"}, {"name": "customers.edit"},
    ]}).status_code == 200
    blocked = http.post(path, headers=shop_headers, json={"customer_id": foreign["id"], "protocol": "vless"})
    assert blocked.status_code == 403 and blocked.json()["detail"] == "server_not_assigned"

    assignment = http.put(f"/api/servers/panel/{endpoint}/isps", headers=auth, json={"reseller_ids": [other]})
    assert assignment.status_code == 200 and assignment.json()["applied"]
    cross = http.post(path, headers=shop_headers, json={"customer_id": customer["id"], "protocol": "vless"})
    assert cross.status_code == 403
    own = http.post(path, headers=shop_headers, json={"customer_id": foreign["id"], "protocol": "vless"})
    assert own.status_code == 200
    http.post("/api/groups/" + group, headers=auth, json={"protocols": ["sstp"]})
    paths = []
    previous = panel.__call__

    def counting(method, path, form=None, json_body=None, headers=None, query=None):
        paths.append(path)
        return previous(method, path, form, json_body, headers, query)

    panel.__call__ = counting
    again = http.post("/api/ras/endpoint/" + endpoint + "/sync", headers=auth)
    alice = next(item for item in again.json()["results"] if item["detail"] == "protocol_excluded")
    assert alice["remote_unchanged"] is True and alice["customer_kept"] is True
    assert not any("/del/" in path for path in paths)
    with app.state.sessions() as db:
        row = db.scalar(select(RasAssignment).where(RasAssignment.customer_id == customer["id"]))
        kept = db.scalar(select(Customer).where(Customer.username == "alice"))
        assert row.policy_state == "excluded" and row.enabled == 1
        assert kept is not None and kept.status == "active"
        assert any(item.get("remark") == "acct-" + customer["id"] for item in panel.inbounds)
    blocked = http.post("/api/wireguard/peers", headers=auth, json={
        "group_id": "not-a-router", "name": "phone", "customer_id": customer["id"],
    })
    assert blocked.status_code == 400 and blocked.json()["detail"] == "protocol_excluded"


def test_migration_does_not_rewrite_a_stored_group(tmp_path=None):
    from ng.db import make_engine
    from ng.migrate import migrate
    engine = make_engine("sqlite://")
    migrate(engine)
    with engine.begin() as connection:
        connection.execute(text(
            "INSERT INTO resellers (id, name, status, max_session_cap, wallet_units, allowed_protocols, created_at) "
            "VALUES ('isp', 'old', 'active', 1, 0, '[\"sstp\"]', '2020-01-01T00:00:00+00:00')"
        ))
        connection.execute(text(
            "INSERT INTO groups (id, reseller_id, name, session_cap, protocols, quota_mode, traffic_quota_bytes, created_at) "
            "VALUES ('grp', 'isp', 'imported', 1, '[\"sstp\"]', NULL, NULL, '2020-01-01T00:00:00+00:00')"
        ))
    migrate(engine)
    with engine.connect() as connection:
        mode = connection.execute(text("SELECT quota_mode, protocols FROM groups WHERE id = 'grp'")).one()
    assert mode[0] is None and json.loads(mode[1]) == ["sstp"]
