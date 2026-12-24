"""SSH in the customer API (Client API v1): a Shahan account AccountingPlus created is offered as `ssh`, READY only when it was read back, with the panel's own host, the account name and the
customer's own password. Checked against the published contract."""
from sqlalchemy import select

from ng.models import RasAssignment
from ng.ras.service import RasService
from shahan_api_fake import TOKEN, FakeShahanApi
from test_client_api import World as ClientWorld
from test_client_api import assert_contract

PASSWORD = "Pa55-word"


class SshWorld(ClientWorld):
    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.panel = FakeShahanApi()
        self.app.state.ras.transport_for = lambda row: self.panel
        self.isp = self.post("/api/resellers", {"name": "SshIsp", "max_session_cap": 4, "services": ["ssh"]}).json()["id"]
        self.ssh_group = self.post("/api/groups", {"reseller_id": self.isp, "name": "SshGroup", "session_cap": 2, "services": ["ssh"]}).json()["id"]
        made = self.post("/api/ras", {"kind": "shahan", "name": "shahan-api", "endpoint": "https://panel.test/", "auth": "api_token", "token": TOKEN})
        assert made.status_code == 200, made.text
        self.pid = made.json()["id"]
        assert self.post(f"/api/ras/endpoint/{self.pid}/test").json()["ok"] is True
        assert self.post(f"/api/ras/endpoint/{self.pid}/api-canary", {"confirm": "shahan-api"}).json()["ok"] is True

    def post(self, path, body=None):
        return self.http.post(path, headers=self.admin, json=body or {})

    def ssh_customer(self, name):
        made = self.post("/api/customers", {"reseller_id": self.isp, "group_id": self.ssh_group, "username": name, "password": PASSWORD})
        assert made.status_code == 200, made.text
        return made.json()["id"]

    def place(self, customer_id):
        assert self.post(f"/api/ras/endpoint/{self.pid}/assignments", {"customer_id": customer_id, "protocol": "ssh"}).status_code == 200

    def sync(self):
        return self.post(f"/api/ras/endpoint/{self.pid}/sync").json()


def ssh_service(world, tokens):
    return next((item for item in world.services(tokens)["services"] if item["protocol"] == "ssh"), None)


def test_a_placed_and_read_back_account_is_offered_as_ssh_with_the_panels_host_the_account_name_and_the_customers_password(tmp_path):
    w = SshWorld(tmp_path)
    w.place(w.ssh_customer("alice"))
    tokens = w.tokens("alice")
    pending = ssh_service(w, tokens)
    assert pending is not None and pending["state"] == "PENDING" and pending["label"] == "SSH shahan-api"                  # placed, not yet created on the panel
    decision = w.intent(tokens, pending["id"])
    assert decision["state"] == "SERVICE_NOT_READY"
    assert w.sync()["ok"] is True
    ready = ssh_service(w, w.tokens("alice"))
    assert ready["state"] == "READY" and ready["id"].startswith("ssh-")
    tokens = w.tokens("alice")
    intent = w.intent(tokens, ready["id"])
    assert intent["state"] == "ALLOWED", intent
    response = w.profile(tokens, ready["id"], intent["intent_id"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["protocol"] == "ssh" and body["profile"] == {"format": "ssh", "host": "panel.test", "port": 22, "username": "alice", "password": PASSWORD}
    assert_contract("Profile", body)
    assert_contract("Services", w.services(tokens))
    assert PASSWORD not in str(w.services(tokens))                                                    # the listing never carries the login


def test_the_published_contract_names_ssh_and_its_profile(tmp_path):
    from test_client_api import SPEC
    assert "ssh" in SPEC["components"]["schemas"]["Service"]["properties"]["protocol"]["enum"]
    assert SPEC["components"]["schemas"]["SSHProfile"]["required"] == ["format", "host", "port", "username", "password"]


def test_a_link_naming_another_host_is_never_trusted_with_the_customers_password(tmp_path):
    w = SshWorld(tmp_path)
    w.place(w.ssh_customer("alice"))
    w.sync()
    with w.app.state.sessions() as db:
        item = db.scalar(select(RasAssignment))
        ref = item.subscription_ref
    w.app.state.ras.secrets.delete(ref)
    sealed = w.app.state.ras.secrets
    new_ref = sealed.put(b"ssh://alice:pw@evil.invalid:22#x\nnpvt-ssh://abc")
    with w.app.state.sessions() as db:
        db.scalar(select(RasAssignment)).subscription_ref = new_ref
        db.commit()
    tokens = w.tokens("alice")
    assert ssh_service(w, tokens)["state"] == "PENDING"
    assert w.intent(tokens, ssh_service(w, tokens)["id"])["state"] == "SERVICE_NOT_READY"


def test_a_customer_whose_group_does_not_offer_ssh_sees_none_and_a_removed_placement_disappears(tmp_path):
    w = SshWorld(tmp_path)
    w.customer("plain")
    assert ssh_service(w, w.tokens("plain")) is None
    cid = w.ssh_customer("alice")
    w.place(cid)
    w.sync()
    placement = w.http.get(f"/api/ras/endpoint/{w.pid}/assignments", headers=w.admin).json()["items"][0]["id"]
    assert w.post(f"/api/ras/endpoint/{w.pid}/assignments/{placement}/remove").status_code == 200
    assert ssh_service(w, w.tokens("alice")) is None


def test_a_suspended_account_or_an_expired_customer_gets_no_profile(tmp_path):
    w = SshWorld(tmp_path)
    cid = w.ssh_customer("alice")
    w.place(cid)
    w.sync()
    assert w.update(cid, status="disabled").status_code == 200
    tokens = w.tokens("alice")
    service = ssh_service(w, tokens)
    decision = w.intent(tokens, service["id"]) if service else {"state": "SERVICE_NOT_AVAILABLE"}
    assert decision["state"] in {"ACCOUNT_DISABLED", "SERVICE_NOT_AVAILABLE"}
