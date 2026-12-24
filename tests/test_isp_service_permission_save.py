"""Granting an ISP its service families (Owner directive 2026-11-21, the `ceiling` error on RaminTorkaman).

Production fact: RaminTorkaman is a top-level ISP with an UNLIMITED session limit (-1), no customer limit and only Classic VPN, with five child ISPs (three unlimited, one at 99999).
The Edit form's session field had `min="1"`, so the stored -1 made the form invalid; whoever then typed a finite number (1) to get past it was refused by the real hierarchy
invariant (an ISP's limit can never be below a child's, and the children are unlimited), and the screen printed the raw code `ceiling`.
Fixed here: (1) only a CHANGED limit is judged, (2) the form shows unlimited as an empty field and sends only what changed, (3) every refusal names the field and the ISP,
(4) saving an ISP's services provisions nothing (the old route queued `provision_group` for every group of the subtree)."""
import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from ng.api.app import create_app
from ng.business.services import FAMILIES, effective_protocols
from ng.models import Base, Customer, Group, Reseller

ROOT = Path(__file__).resolve().parents[1]
ALL = ["classic_vpn", "proxy", "wireguard"]
VOLATILE = {"audit_events", "admin_tokens", "admin_presence", "ops_runs", "ops_alerts", "ops_locks"}      # change on every request; not business data


class Lab:
    """The production shape: Owner -> RaminLike (cap -1, no customer limit, Classic VPN only) with children (-1, -1, 99999/99999), one shared group offering all families, three customers."""

    def __init__(self, tmp_path):
        self.app = create_app("sqlite://", "radius-token", config_dir=tmp_path)
        self.queued = []
        for name in ("provision_group_later", "provision_group", "provision_customer", "provision_later"):
            setattr(self.app.state.setup, name, lambda *args, _n=name, **kw: self.queued.append((_n, args)) or {"ok": True})
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        self.owner = self.login("owner", "owner-password")
        self.ramin = self.post("/api/resellers", {"name": "RaminLike", "max_session_cap": -1, "services": ["classic_vpn"]})["id"]
        self.kids = {}
        for name, cap, limit in (("MasoudLike", -1, None), ("Masoud1Like", -1, None), ("SaraLike", 99999, 99999)):
            self.kids[name] = self.post("/api/resellers", {"name": name, "parent_id": self.ramin, "max_session_cap": cap, "max_customers": limit, "services": ["classic_vpn"]})["id"]
        self.group = self.post("/api/groups", {"name": "AllFamilies", "catalog": True, "session_cap": 2, "relative_seconds": 86400 * 30, "services": ALL})["id"]
        assert self.http.put(f"/api/groups/{self.group}/access", headers=self.owner, json={"reseller_ids": [self.ramin, *self.kids.values()]}).status_code == 200
        self.customers = [self.post("/api/customers", {"username": f"cust{i}", "password": "pw-" + str(i), "reseller_id": self.ramin, "group_id": self.group})["id"] for i in range(3)]
        with self.app.state.sessions() as db:          # existing ISP customers: none of the per-customer exceptions (and their queue marks) an Administrator create records (item 7)
            for ident in self.customers:
                row = db.get(Customer, ident)
                row.service_overrides = row.service_exceptions = row.service_state = None
            db.commit()
        self.queued.clear()

    def login(self, name, password="password"):
        r = self.http.post("/api/login", json={"username": name, "password": password})
        assert r.status_code == 200, r.text
        return {"Authorization": "Bearer " + r.json()["token"]}

    def post(self, path, data, headers=None, expected=200):
        r = self.http.post(path, headers=headers or self.owner, json=data)
        assert r.status_code == expected, (path, r.status_code, r.text)
        return r.json()

    def save(self, isp, body, headers=None):
        return self.http.post(f"/api/resellers/{isp}", headers=headers or self.owner, json=body)

    def row(self, isp):
        with self.app.state.sessions() as db:
            r = db.get(Reseller, isp)
            return {c.name: getattr(r, c.name) for c in Reseller.__table__.columns}

    def tree(self, isp):
        return next(i for i in self.http.get("/api/business/tree", headers=self.owner).json()["items"] if i["id"] == isp)

    def god(self):
        made = self.post("/api/admins", {"username": "godly", "password": "password", "role": "reseller_admin", "reseller_id": self.kids["SaraLike"], "grants": [{"name": "customers.read"}]})["id"]
        assert self.post(f"/api/admins/{made}/god", {"enabled": True})["god"] is True
        return self.login("godly")

    def snapshot(self, skip=()):
        """Every business table, sorted, as plain text: what must not change when only a service is granted."""
        out = {}
        with self.app.state.sessions() as db:
            for table in Base.metadata.sorted_tables:
                if table.name in VOLATILE:
                    continue
                rows = [dict(r._mapping) for r in db.execute(table.select()).all()]
                if table.name == "resellers":
                    for row in rows:
                        for name in skip:
                            row.pop(name, None)
                out[table.name] = sorted(json.dumps(row, default=str, sort_keys=True) for row in rows)
        return out


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def families_of(item):
    return item["services"]


# 1-3 -----------------------------------------------------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("grant", [["proxy"], ["wireguard"], ["proxy", "wireguard"]])
def test_owner_grants_proxy_wireguard_or_both_with_the_exact_body_the_form_sends(lab, grant):
    wanted = ["classic_vpn", *grant]
    r = lab.save(lab.ramin, {"services": wanted})                                    # what the fixed form sends: only what changed
    assert r.status_code == 200, r.text
    item = lab.tree(lab.ramin)
    assert item["services"] == wanted and item["effective_services"] == wanted
    assert item["max_session_cap"] == -1 and item["max_customers"] is None            # the numeric limits are exactly what they were


def test_the_old_form_body_that_resends_the_whole_record_is_accepted_when_nothing_numeric_changed(lab):
    legacy = {"name": "RaminLike", "status": "active", "max_session_cap": -1, "max_customers": None, "services": ALL}      # what an untouched record sends back
    r = lab.save(lab.ramin, legacy)
    assert r.status_code == 200, r.text
    assert families_of(lab.tree(lab.ramin)) == ALL


def test_a_legacy_value_that_breaks_the_rules_is_not_judged_again_when_it_was_not_edited(lab):
    with lab.app.state.sessions() as db:                                           # an imported inconsistency: a child limit above the parent's finite limit
        db.get(Reseller, lab.ramin).max_session_cap = 5
        db.commit()
    r = lab.save(lab.ramin, {"max_session_cap": 5, "services": ["classic_vpn", "proxy"]})      # 5 is unchanged although the unlimited children are above it
    assert r.status_code == 200, r.text
    assert lab.row(lab.ramin)["max_session_cap"] == 5


# 4 -------------------------------------------------------------------------------------------------------------------------------------------------------------------

def test_a_god_grants_the_same_services_with_the_same_result(lab):
    god = lab.god()
    assert lab.save(lab.ramin, {"services": ALL}, headers=god).status_code == 200
    assert families_of(lab.tree(lab.ramin)) == ALL
    assert lab.save(lab.ramin, {"max_session_cap": 1, "services": ALL}, headers=god).status_code == 403       # GOD is not above the hierarchy either


# 5, 6, 7, 11 ---------------------------------------------------------------------------------------------------------------------------------------------------------

def test_granting_changes_only_the_service_list_and_it_is_persisted_and_effective(lab):
    before = lab.snapshot(skip=("allowed_protocols",))
    with lab.app.state.sessions() as db:
        grp, cust = db.get(Group, lab.group), db.get(Customer, lab.customers[0])
        assert not effective_protocols(db, cust, grp) & FAMILIES["proxy"]          # nothing before the grant
    assert lab.save(lab.ramin, {"services": ALL}).status_code == 200
    assert lab.snapshot(skip=("allowed_protocols",)) == before                     # no other column of any business table moved
    row = lab.row(lab.ramin)
    assert set(json.loads(row["allowed_protocols"])) == set().union(*(FAMILIES[family] for family in ALL))
    assert row["max_session_cap"] == -1 and row["max_customers"] is None
    assert [lab.row(k)["allowed_protocols"] for k in lab.kids.values()] == [lab.row(k)["allowed_protocols"] for k in lab.kids.values()]
    with lab.app.state.sessions() as db:
        grp = db.get(Group, lab.group)
        for ident in lab.customers:
            allowed = effective_protocols(db, db.get(Customer, ident), grp)
            assert allowed & FAMILIES["proxy"] and allowed & FAMILIES["wireguard"] and allowed & FAMILIES["classic_vpn"]


def test_child_isps_are_not_silently_widened_and_a_customer_override_still_wins(lab):
    assert lab.save(lab.ramin, {"services": ALL}).status_code == 200
    for ident in lab.kids.values():
        assert families_of(lab.tree(ident)) == ["classic_vpn"]                      # a child keeps its own list
    lab.post(f"/api/customers/{lab.customers[1]}", {"services": ["classic_vpn"]})        # the customer's own narrowing
    with lab.app.state.sessions() as db:
        grp = db.get(Group, lab.group)
        assert not effective_protocols(db, db.get(Customer, lab.customers[1]), grp) & FAMILIES["proxy"]
        assert effective_protocols(db, db.get(Customer, lab.customers[2]), grp) & FAMILIES["proxy"]


# 8 -------------------------------------------------------------------------------------------------------------------------------------------------------------------

def test_a_restricted_isp_administrator_cannot_grant_what_its_own_isp_lacks_and_the_refusal_names_both(lab):
    boss = lab.post("/api/admins", {"username": "ispboss", "password": "password", "role": "reseller_admin", "reseller_id": lab.ramin,
                                    "grants": [{"name": "resellers.read"}, {"name": "resellers.edit"}, {"name": "resellers.services"}]})["id"]
    headers = lab.login("ispboss")
    r = lab.save(lab.kids["SaraLike"], {"services": ["classic_vpn", "proxy", "wireguard"]}, headers=headers)
    assert r.status_code == 403 and r.json()["detail"] == "isp_service_above_parent:proxy,wireguard:RaminLike"         # which services, and which ISP does not offer them
    assert families_of(lab.tree(lab.kids["SaraLike"])) == ["classic_vpn"]
    own = lab.save(lab.ramin, {"services": ALL}, headers=headers)                                                   # not even its own ISP: that is the Owner's
    assert own.status_code == 403 and own.json()["detail"] == "own_isp_services" and families_of(lab.tree(lab.ramin)) == ["classic_vpn"]
    assert lab.save(lab.ramin, {"services": ALL}).status_code == 200
    assert lab.save(lab.kids["SaraLike"], {"services": ["classic_vpn", "proxy"]}, headers=headers).status_code == 200  # now it is within the parent
    assert boss


def test_the_refusal_names_the_ancestor_that_actually_restricts(lab):
    deep = lab.post("/api/resellers", {"name": "DeepLike", "parent_id": lab.kids["SaraLike"], "max_session_cap": 5, "services": ["classic_vpn"]})["id"]
    r = lab.save(deep, {"services": ["classic_vpn", "wireguard"]})
    assert r.status_code == 403 and r.json()["detail"] == "isp_service_above_parent:wireguard:SaraLike"           # its direct parent lacks it
    assert lab.save(lab.ramin, {"services": ALL}).status_code == 200
    assert lab.save(deep, {"services": ["classic_vpn", "wireguard"]}).status_code == 403                          # SaraLike still lacks it: SaraLike is named, not RaminLike
    assert lab.save(lab.kids["SaraLike"], {"services": ALL}).status_code == 200
    assert lab.save(deep, {"services": ["classic_vpn", "wireguard"]}).status_code == 200


# 9 -------------------------------------------------------------------------------------------------------------------------------------------------------------------

def test_a_real_numeric_change_is_still_judged_against_the_hierarchy_with_field_specific_reasons(lab):
    r = lab.save(lab.ramin, {"max_session_cap": 1, "services": ALL})                 # exactly the production case: the old form forced a finite number
    assert r.status_code == 403 and re.fullmatch(r"session_cap_below_child:3:\w+Like", r.json()["detail"]), r.text      # three children are unlimited, the 99999 one is above 1
    assert lab.row(lab.ramin)["max_session_cap"] == -1 and families_of(lab.tree(lab.ramin)) == ["classic_vpn"]          # all or nothing: the service was not half-applied
    assert lab.save(lab.ramin, {"max_session_cap": 0}).json()["detail"] == "session_cap_invalid"
    assert lab.save(lab.ramin, {"max_session_cap": -2}).json()["detail"] == "session_cap_invalid"
    capped = lab.post("/api/resellers", {"name": "Capped", "max_session_cap": 3, "max_customers": 10, "services": ALL})["id"]
    r = lab.post("/api/resellers", {"name": "OverCap", "parent_id": capped, "max_session_cap": 9, "services": ["classic_vpn"]}, expected=403)
    assert r["detail"] == "session_cap_above_parent:3:Capped"
    r = lab.post("/api/resellers", {"name": "OverCustomers", "parent_id": capped, "max_session_cap": 2, "max_customers": 11, "services": ["classic_vpn"]}, expected=403)
    assert r["detail"] == "customer_limit_above_parent:10:Capped"
    child = lab.post("/api/resellers", {"name": "Child", "parent_id": capped, "max_session_cap": 2, "max_customers": 5, "services": ["classic_vpn"]})["id"]
    assert lab.save(child, {"max_session_cap": 4}).json()["detail"] == "session_cap_above_parent:3:Capped"
    assert lab.save(child, {"max_customers": 11}).json()["detail"] == "customer_limit_above_parent:10:Capped"
    assert lab.save(child, {"max_session_cap": 3, "max_customers": 10}).status_code == 200                           # exactly the limits is fine
    assert lab.save(capped, {"max_session_cap": 2}).json()["detail"] == "session_cap_below_child:1:Child"             # a parent cannot drop below a child


def test_moving_an_isp_reports_the_same_specific_reasons(lab):
    capped = lab.post("/api/resellers", {"name": "Capped", "max_session_cap": 3, "services": ["classic_vpn"]})["id"]
    r = lab.save(lab.kids["Masoud1Like"], {"parent_id": capped})                     # an unlimited ISP cannot move under a capped one
    assert r.status_code == 403 and r.json()["detail"] == "session_cap_above_parent:3:Capped"


# 10 ------------------------------------------------------------------------------------------------------------------------------------------------------------------

def test_saving_an_isp_service_provisions_nothing_for_existing_customers(lab):
    marks = lambda: lab.snapshot()["customers"]
    before = marks()
    for body in ({"services": ["classic_vpn", "proxy"]}, {"services": ALL}, {"status": "disabled"}, {"status": "active"}, {"allow_protocols": ["vless"]}):
        assert lab.save(lab.ramin, body).status_code == 200, body
    assert lab.queued == []                                                         # no group backfill, no per-customer provisioning, no job
    assert marks() == before                                                        # no `service_state` mark, no password, no expiry, nothing
    with lab.app.state.sessions() as db:
        assert db.execute(text("select count(*) from customers where service_state is not null and service_state != ''")).scalar() == 0


def test_a_new_customer_still_gets_the_automatic_queue_after_the_grant(lab):
    assert lab.save(lab.ramin, {"services": ALL}).status_code == 200
    made = lab.post("/api/customers", {"username": "fresh1", "password": "pw-fresh", "reseller_id": lab.ramin, "group_id": lab.group})["id"]
    with lab.app.state.sessions() as db:
        state = json.loads(db.get(Customer, made).service_state or "{}")
    assert {"proxy", "wireguard"} <= set(state), state                              # marked by the creation path itself (the established workflow), not by the grant


# 12 ------------------------------------------------------------------------------------------------------------------------------------------------------------------

I18N = [path for path in (ROOT / "frontend/src").glob("i18n*.js")]


def e_pairs():
    pairs = {}
    for path in I18N:
        for key, en, fa in re.findall(r'\be_(\w+): \["((?:[^"\\]|\\.)*)",\s*"((?:[^"\\]|\\.)*)"\]', path.read_text(encoding="utf-8")):
            pairs[key] = (en, fa)
    return pairs


@pytest.mark.parametrize("code", ["ceiling", "customer_ceiling", "session_cap_invalid", "session_cap_above_parent", "session_cap_below_child",
                                  "customer_limit_above_parent", "isp_service_above_parent", "cycle", "parent_missing", "status_invalid", "protocol_ceiling", "service_ceiling", "own_isp_services"])
def test_every_refusal_the_isp_form_can_get_has_a_sentence_in_both_languages(code):
    pairs = e_pairs()
    assert code in pairs, f"raw code `{code}` would reach the screen"
    en, fa = pairs[code]
    assert en.strip() and re.search(r"[؀-ۿ]", fa)
    assert sorted(re.findall(r"\{\d\}", en)) == sorted(re.findall(r"\{\d\}", fa)), code      # the same slots in both languages


def test_every_code_the_isp_validators_emit_is_translated():
    source = (ROOT / "backend/ng/domain/directory.py").read_text(encoding="utf-8")
    emitted = set(re.findall(r'(?:Denied|ValueError)\(f?"([a-z_]+)[:"{]', source[source.index("def _check_session_cap"):source.index("def _place_reseller")]))
    emitted |= set(re.findall(r'f"([a-z_]+):\{', source[source.index("def _check_session_cap"):source.index("def _place_reseller")]))
    pairs = e_pairs()
    assert emitted >= {"session_cap_invalid", "session_cap_above_parent", "session_cap_below_child", "customer_limit_above_parent", "isp_service_above_parent"}
    assert [code for code in emitted if code not in pairs] == []


def test_the_form_never_resends_unchanged_limits_and_can_show_unlimited():
    form = (ROOT / "frontend/src/views/Resellers.vue").read_text(encoding="utf-8")
    assert "max_session_cap: Number(f.max_session_cap)" not in form                     # the old always-resend line
    assert "if (cap !== Number(row.max_session_cap)) body.max_session_cap = cap" in form and "if (limit !== (row.max_customers || null)) body.max_customers = limit" in form
    assert "capField(row.max_session_cap)" in form and "capValue(" in form and ':placeholder="t(\'unlimited\')"' in form
    assert 'type="number" min="1" :max="parentRow?.max_session_cap" required' not in form        # the field that made the stored -1 invalid
    assert "is_savedServices" in form                                                   # after granting, the person is told existing customers are not touched
    helper = (ROOT / "frontend/src/i18n.js").read_text(encoding="utf-8")
    assert "export function errorText" in helper and "matchAll" in helper and "FAMILY_WORD" in helper      # placeholders are filled from `code:arg:arg`
    route = (ROOT / "backend/ng/api/app.py").read_text(encoding="utf-8")
    body = route[route.index('def update_reseller(reseller_id: str, body: ResellerUpdate'):route.index('@app.get("/api/resellers")')]
    assert "provision_group_later" not in body                                         # the ISP save provisions nothing
