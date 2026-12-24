"""SSH on a catalog group (the VIP case): the Owner's own row homes every catalog group, so it must offer every service family.

The IBSng importer once wrote that row with three families (Classic VPN, Proxy, WireGuard) and no SSH, so the group editor refused SSH on every catalog group ("ISP not authorized")
while an ISP such as RaminTorkaman, a top-level ISP with all four families, showed SSH as allowed. The row stands for the Owner: it is never limited, whatever list an older
import stored on it, and the importer now writes all four. What stays true: an ISP-private group, a child ISP and a customer are still limited by THEIR OWN ISP chain."""
import json

import pytest
from sqlalchemy import select

from ng.business.services import FAMILIES, effective_protocols, entitlement
from ng.domain import group_catalog
from ng.models import Customer, Group, RasAssignment, Reseller, WgPeer
from tests.test_group_catalog import World
from tests.test_ibsng_import import approve, client as import_client
from tests.test_ibsng_owner_import import tree_file, upload

CLASSIC, ALL3, ALL4 = ["classic_vpn"], ["classic_vpn", "proxy", "wireguard"], ["classic_vpn", "proxy", "wireguard", "ssh"]
CLASSIC_ENGINES = {"sstp", "l2tp", "openvpn", "ikev2"}
# the Owner row exactly as the importer stored it on the live system: nine engines, no `ssh`
RAMIN = "vip-ramintorkaman"
IMPORTED_OWNER_ROW = ["ikev2", "l2tp", "openvpn", "shadowsocks", "sstp", "trojan", "vless", "vmess", "wireguard"]


class Lab(World):
    """The live shape: the Owner row (importer-written), RaminTorkaman with all four families and a classic-only child chain, HossinYousefi (classic only) with Milad below it,
    and the catalog group VIP (Classic VPN only) usable by all of them."""

    def __init__(self):
        super().__init__()
        with self.app.state.sessions() as db:
            row = group_catalog.ensure_owner_root(db)
            row.allowed_protocols = json.dumps(IMPORTED_OWNER_ROW)
            db.commit()
            self.owner_row_id = row.id
        self.ramin = self.isp("RaminTorkaman", services=ALL4)
        self.sina = self.isp("SinaSeyfollahi", self.ramin.id, CLASSIC)
        self.sina2 = self.isp("sina2", self.sina.id, CLASSIC)
        self.hossin = self.isp("HossinYousefi", services=CLASSIC)
        self.milad = self.isp("Milad", self.hossin.id, CLASSIC)
        self.vip = self.catalog_group("VIP", services=CLASSIC)
        self.allow(self.vip, self.ramin, self.sina2, self.milad)
        self.members = {isp.name: self.customer(isp, self.vip, "vip-" + isp.name.lower()) for isp in (self.ramin, self.sina2, self.milad)}

    def save_group(self, group, services, headers=None):
        return self.http.post(f"/api/groups/{getattr(group, 'id', group)}", headers=headers or self.owner_h, json={"services": services})

    def resellers(self):
        return {row["name"]: row for row in self.http.get("/api/resellers", headers=self.owner_h).json()["items"]}

    def group(self, name):
        return next(item for item in self.groups() if item["name"] == name)

    def effective(self, username):
        with self.app.state.sessions() as db:
            customer = db.scalar(select(Customer).where(Customer.username == username))
            return effective_protocols(db, customer, db.get(Group, customer.group_id))

    def entitlement_of(self, username):
        with self.app.state.sessions() as db:
            customer = db.scalar(select(Customer).where(Customer.username == username))
            return {row["id"]: row for row in entitlement(db, customer, db.get(Group, customer.group_id))}


@pytest.fixture()
def lab():
    return Lab()


# ---- the reported failure -----------------------------------------------------------------------------------------------------

def test_the_owner_can_turn_ssh_on_for_the_vip_group_although_its_home_row_predates_ssh(lab):
    assert lab.group("VIP")["services"] == CLASSIC and lab.group("VIP")["catalog"] is True and lab.group("VIP")["reseller_name"] == "Administrator"
    saved = lab.save_group(lab.vip, CLASSIC + ["ssh"])
    assert saved.status_code == 200, saved.text                                          # was 403 protocol_ceiling: the home row (Owner) stored no `ssh`
    item = lab.group("VIP")
    assert item["services"] == CLASSIC + ["ssh"] and item["effective_services"] == CLASSIC + ["ssh"]
    assert set(json.loads(item["protocols"])) == CLASSIC_ENGINES | {"ssh"}


def test_the_group_editor_is_told_the_owner_row_offers_every_family_so_ssh_is_not_greyed_out(lab):
    rows = lab.resellers()
    owner = rows["Administrator"]
    assert owner["owner_root"] is True
    assert owner["effective_services"] == sorted(ALL4) and owner["services"] == sorted(ALL4)   # what Groups.vue reads as the ceiling of a catalog group
    assert rows["RaminTorkaman"]["effective_services"] == sorted(ALL4)                          # the ISP badge and the group ceiling now agree
    assert rows["sina2"]["effective_services"] == CLASSIC and rows["Milad"]["effective_services"] == CLASSIC


def test_the_stored_list_of_the_owner_row_is_never_rewritten_by_reading_or_saving_a_group(lab):
    assert lab.save_group(lab.vip, CLASSIC + ["ssh"]).status_code == 200
    with lab.app.state.sessions() as db:
        assert json.loads(db.get(Reseller, lab.owner_row_id).allowed_protocols) == IMPORTED_OWNER_ROW        # no data correction: the logic alone heals it


# ---- what must stay limited ---------------------------------------------------------------------------------------------------

def test_only_customers_of_isps_that_really_have_ssh_become_entitled(lab):
    assert lab.save_group(lab.vip, CLASSIC + ["ssh"]).status_code == 200
    assert lab.effective(RAMIN) == CLASSIC_ENGINES | {"ssh"}
    assert lab.effective("vip-sina2") == CLASSIC_ENGINES and lab.effective("vip-milad") == CLASSIC_ENGINES            # their ISP chains do not offer SSH
    blocked = lab.entitlement_of("vip-sina2")["ssh"]
    assert blocked["entitled"] is False and blocked["blocker"] == "isp_not_authorized" and blocked["group_offers"] is True and blocked["isp_allows"] is False
    assert lab.entitlement_of(RAMIN)["ssh"]["entitled"] is True


def test_the_preview_counts_who_would_gain_ssh_and_who_the_isp_ceiling_still_blocks(lab):
    seen = lab.http.post(f"/api/business/groups/{lab.vip.id}/services/preview", headers=lab.owner_h, json={"services": CLASSIC + ["ssh"]}).json()
    ssh = next(row for row in seen["families"] if row["family"] == "ssh")
    assert ssh["gain"] == 1 and ssh["isp_blocked"] == 2 and ssh["sample"] == [RAMIN]
    assert seen["provisioning_runs_now"] is False and seen["note"] == "group_change_never_provisions"


def test_an_isp_private_group_is_still_limited_by_its_own_isp(lab):
    refused = lab.http.post("/api/groups", headers=lab.owner_h, json={"name": "private-sina2", "reseller_id": lab.sina2.id, "services": ["ssh"]})
    assert refused.status_code == 403 and refused.json()["detail"] == "protocol_ceiling"
    private = lab.http.post("/api/groups", headers=lab.owner_h, json={"name": "private-ramin", "reseller_id": lab.ramin.id, "services": CLASSIC + ["ssh"]})
    assert private.status_code == 200, private.text                                       # RaminTorkaman has SSH: its own group may offer it
    own = next(item for item in lab.groups() if item["name"] == "private-ramin")
    assert lab.save_group(own["id"], CLASSIC).status_code == 200


def test_an_isp_administrator_cannot_use_the_owner_row_to_get_what_its_isp_lacks(lab):
    admin = lab.admin_of(lab.sina2, "sina2-admin")
    refused = lab.http.post("/api/groups", headers=admin, json={"name": "mine", "reseller_id": lab.sina2.id, "services": ["ssh"]})
    assert refused.status_code == 403 and refused.json()["detail"] == "protocol_ceiling"
    assert lab.http.post(f"/api/groups/{lab.vip.id}", headers=admin, json={"services": CLASSIC + ["ssh"]}).status_code in (403, 404)         # a catalog group is the Owner's
    assert lab.group("VIP")["services"] == CLASSIC


def test_a_child_isp_still_cannot_offer_what_its_parent_chain_lacks(lab):
    child = lab.http.post(f"/api/resellers/{lab.milad.id}", headers=lab.owner_h, json={"services": CLASSIC + ["ssh"]})
    assert child.status_code == 403 and child.json()["detail"] == "isp_service_above_parent:ssh:HossinYousefi"
    allowed = lab.http.post(f"/api/resellers/{lab.sina.id}", headers=lab.owner_h, json={"services": CLASSIC + ["ssh"]})
    assert allowed.status_code == 200, allowed.text                                      # its parent RaminTorkaman has SSH
    assert lab.resellers()["sina2"]["effective_services"] == CLASSIC                    # sina2 keeps its own list: nothing is inherited downwards


def test_no_other_isp_gains_ssh_and_no_other_family_changes(lab):
    before = {name: row["effective_services"] for name, row in lab.resellers().items() if name != "Administrator"}
    assert lab.save_group(lab.vip, CLASSIC + ["ssh"]).status_code == 200
    after = {name: row["effective_services"] for name, row in lab.resellers().items() if name != "Administrator"}
    assert after == before
    assert after["HossinYousefi"] == CLASSIC and after["SinaSeyfollahi"] == CLASSIC and after["RaminTorkaman"] == sorted(ALL4)


# ---- the other families keep working ------------------------------------------------------------------------------------------

def test_classic_proxy_and_wireguard_are_unchanged_by_the_ssh_fix(lab):
    wide = lab.catalog_group("ALL3", services=ALL3)
    lab.allow(wide, lab.ramin, lab.sina2)
    lab.customer(lab.ramin, wide, "wide-ramin"), lab.customer(lab.sina2, wide, "wide-sina2")
    assert set(lab.group("ALL3")["services"]) == set(ALL3)
    assert lab.effective("wide-ramin") == set().union(*(FAMILIES[f] for f in ALL3))                        # three families, no SSH, as before
    assert lab.effective("wide-sina2") == CLASSIC_ENGINES                                                  # the classic-only chain still cuts Proxy and WireGuard
    assert lab.save_group(wide, ALL4).status_code == 200
    assert lab.effective("wide-ramin") == set().union(*FAMILIES.values())
    assert lab.effective("wide-sina2") == CLASSIC_ENGINES


def test_turning_ssh_on_and_off_again_leaves_the_group_and_its_members_as_they_were(lab):
    with lab.app.state.sessions() as db:
        counts = (len(db.scalars(select(Customer)).all()), len(db.scalars(select(RasAssignment)).all()), len(db.scalars(select(WgPeer)).all()))
    assert lab.save_group(lab.vip, CLASSIC + ["ssh"]).status_code == 200
    assert lab.save_group(lab.vip, CLASSIC).status_code == 200
    assert lab.group("VIP")["services"] == CLASSIC and lab.group("VIP")["customers"] == 3
    with lab.app.state.sessions() as db:
        assert (len(db.scalars(select(Customer)).all()), len(db.scalars(select(RasAssignment)).all()), len(db.scalars(select(WgPeer)).all())) == counts   # nothing provisioned or removed
    assert lab.effective(RAMIN) == CLASSIC_ENGINES


def test_the_owner_rows_own_customers_follow_the_group_and_nothing_more(lab):
    ids = [lab.owner_row_id, lab.ramin.id, lab.sina2.id, lab.milad.id]
    assert lab.http.put(f"/api/groups/{lab.vip.id}/access", headers=lab.owner_h, json={"reseller_ids": ids}).status_code == 200
    mine = lab.d.create_customer(lab.owner, lab.owner_row_id, lab.vip.id, "owner-direct", "pw-123456")
    assert lab.effective(mine.username) == CLASSIC_ENGINES                                 # the group offers Classic only: the Owner row adds nothing by itself
    assert lab.save_group(lab.vip, CLASSIC + ["ssh"]).status_code == 200
    assert lab.effective(mine.username) == CLASSIC_ENGINES | {"ssh"}


# ---- imported legacy entitlements -----------------------------------------------------------------------------------------------

def test_the_importer_writes_the_owner_row_with_every_family_and_the_catalog_takes_ssh():
    http, auth, app = import_client()
    assert approve(http, auth, upload(http, auth, tree_file())).status_code == 200
    with app.state.sessions() as db:
        owner = db.scalar(select(Reseller).where(Reseller.owner_root == 1))
        assert set(json.loads(owner.allowed_protocols)) == set().union(*FAMILIES.values())
        imported = [row for row in db.scalars(select(Reseller).where(Reseller.owner_root == 0)).all()]
        assert imported and all(not {"ssh"} & set(json.loads(row.allowed_protocols)) for row in imported)    # imported ISPs are NOT granted SSH: that stays the Owner's choice
        group = db.scalar(select(Group).where(Group.reseller_id == owner.id))
        assert group is not None
        group_id = group.id
    saved = http.post(f"/api/groups/{group_id}", headers=auth, json={"services": CLASSIC + ["ssh"]})
    assert saved.status_code == 200, saved.text


def test_an_owner_row_that_an_older_import_left_with_three_families_is_healed_by_the_logic_alone():
    http, auth, app = import_client()
    assert approve(http, auth, upload(http, auth, tree_file())).status_code == 200
    with app.state.sessions() as db:
        owner = db.scalar(select(Reseller).where(Reseller.owner_root == 1))
        owner.allowed_protocols = json.dumps(IMPORTED_OWNER_ROW)
        group_id = db.scalar(select(Group.id).where(Group.reseller_id == owner.id))
        db.commit()
    assert http.post(f"/api/groups/{group_id}", headers=auth, json={"services": CLASSIC + ["ssh"]}).status_code == 200
