"""Scoped Xray routing (ported from legacy) and the panel client's template read/write with read-back."""
import copy
import json

import pytest

from ng.ras import sanaei_routing as routing
from ng.ras.sanaei import PanelError, SanaeiClient

RID = "11111111222233334444555555555555"
OTHER = "99999999222233334444555555555555"
INBOUND, OTHER_INBOUND = "inbound-20001", "inbound-20002"


def template():
    return {"outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "blocked", "protocol": "blackhole"}],
            "routing": {"rules": [{"type": "field", "outboundTag": "blocked", "ip": ["geoip:private"]},
                                  {"type": "field", "inboundTag": [OTHER_INBOUND], "outboundTag": "direct"}]}}


def test_a_direct_route_is_one_rule_after_the_global_denies_and_repeating_it_changes_nothing():
    base = template()
    once = routing.apply_route(base, INBOUND, RID, "DIRECT")
    assert once["routing"]["rules"][1] == {"type": "field", "inboundTag": [INBOUND], "outboundTag": "direct"}
    assert once["routing"]["rules"][0] == base["routing"]["rules"][0]                      # the deny keeps its place
    assert routing.apply_route(once, INBOUND, RID, "DIRECT") == once
    assert base == template(), "the input template must not be modified"


def test_a_tunnel_route_adds_one_owned_loopback_socks_outbound_and_follows_a_port_change():
    once = routing.apply_route(template(), INBOUND, RID, "TUNNEL", 41234)
    tag = routing.outbound_tag(RID)
    assert [o for o in once["outbounds"] if o["tag"] == tag] == [
        {"tag": tag, "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 41234}]}}]
    assert any(r.get("outboundTag") == tag and r.get("inboundTag") == [INBOUND] for r in once["routing"]["rules"])
    assert routing.apply_route(once, INBOUND, RID, "TUNNEL", 41234) == once
    moved = routing.apply_route(once, INBOUND, RID, "TUNNEL", 41999)
    assert [o for o in moved["outbounds"] if o["tag"] == tag][0]["settings"]["servers"][0]["port"] == 41999
    assert len([o for o in moved["outbounds"] if o["tag"] == tag]) == 1


def test_switching_a_tunnel_route_to_direct_drops_the_owned_outbound():
    tunnel = routing.apply_route(template(), INBOUND, RID, "TUNNEL", 41234)
    direct = routing.apply_route(tunnel, INBOUND, RID, "DIRECT")
    assert all(o["tag"] != routing.outbound_tag(RID) for o in direct["outbounds"])
    assert direct == routing.apply_route(template(), INBOUND, RID, "DIRECT")


def test_removing_a_route_restores_the_original_template_exactly():
    base = template()
    for mode, port in (("DIRECT", None), ("TUNNEL", 41234)):
        routed = routing.apply_route(base, INBOUND, RID, mode, port)
        assert routing.remove_route(routed, INBOUND, RID) == base
    assert routing.remove_route(base, INBOUND, RID) == base                                # nothing to remove: no change


def test_routes_for_different_inbounds_do_not_disturb_each_other():
    a = routing.apply_route(template(), INBOUND, RID, "TUNNEL", 41234)
    b = routing.apply_route(a, OTHER_INBOUND + "x", OTHER, "TUNNEL", 42000)
    cleared = routing.remove_route(b, OTHER_INBOUND + "x", OTHER)
    assert cleared == a


@pytest.mark.parametrize("mutate,reason", [
    (lambda c: c["routing"]["rules"].append({"type": "field", "inboundTag": [INBOUND], "network": "udp", "outboundTag": "direct"}),
     "route_rule_ownership_conflict"),
    (lambda c: c["outbounds"].append({"tag": routing.outbound_tag(RID), "protocol": "http", "settings": {}}),
     "route_outbound_ownership_conflict"),
    (lambda c: c["outbounds"].append({"tag": "direct2", "protocol": "freedom"}), "route_direct_outbound_ambiguous"),
])
def test_anything_that_looks_ours_but_is_not_is_a_conflict_not_an_overwrite(mutate, reason):
    config = template()
    mutate(config)
    with pytest.raises(ValueError, match=reason):
        routing.apply_route(config, INBOUND, RID, "DIRECT" if "ambiguous" in reason else "TUNNEL", 41234)


def test_a_route_that_sits_before_a_global_deny_is_refused():
    config = template()
    config["routing"]["rules"].insert(0, {"type": "field", "inboundTag": [INBOUND], "outboundTag": "direct"})
    with pytest.raises(ValueError, match="route_rule_precedes_global_deny"):
        routing.apply_route(config, INBOUND, RID, "DIRECT")


def test_bad_input_is_refused():
    with pytest.raises(ValueError, match="invalid_xray_template"):
        routing.apply_route({"outbounds": []}, INBOUND, RID, "DIRECT")
    with pytest.raises(ValueError, match="route_tunnel_not_ready"):
        routing.apply_route(template(), INBOUND, RID, "TUNNEL")
    with pytest.raises(ValueError, match="route_mode_invalid"):
        routing.apply_route(template(), INBOUND, RID, "FIXED_OUTBOUND")
    with pytest.raises(ValueError, match="route_inbound_missing"):
        routing.apply_route(template(), "", RID, "DIRECT")
    no_direct = {"outbounds": [{"tag": "blocked", "protocol": "blackhole"}]}
    with pytest.raises(ValueError, match="route_direct_outbound_missing"):
        routing.apply_route(no_direct, INBOUND, RID, "DIRECT")


def test_the_owned_outbound_is_not_removed_while_something_else_still_uses_it():
    routed = routing.apply_route(template(), INBOUND, RID, "TUNNEL", 41234)
    routed["routing"]["rules"].append({"type": "field", "ip": ["1.1.1.1"], "outboundTag": routing.outbound_tag(RID)})
    with pytest.raises(ValueError, match="route_outbound_still_referenced"):
        routing.remove_route(routed, INBOUND, RID)


def test_describe_summarizes_a_change_for_review():
    after = routing.apply_route(template(), INBOUND, RID, "TUNNEL", 41234)
    summary = routing.describe(template(), after, INBOUND, RID)
    assert summary == {"changes": True, "rule": "added", "outbound": "added", "outbound_tag": routing.outbound_tag(RID), "inbound_tag": INBOUND}
    assert routing.describe(after, after, INBOUND, RID)["changes"] is False


# ----------------------------------------------------------------------------- the panel client


class Panel:
    """Only the template endpoints: POST /panel/api/xray/ (read) and /panel/api/xray/update (write)."""

    def __init__(self, config=None, accept=True, drift=False, as_text=False):
        self.config, self.accept, self.drift, self.as_text = config or template(), accept, drift, as_text
        self.writes = []

    def __call__(self, method, path, form=None, json_body=None, headers=None, query=None, root=False):
        if path == "/panel/api/xray/":
            obj = {"xraySetting": self.config, "outboundTestUrl": "https://t.example/"}
            return 200, {"success": True, "obj": json.dumps(obj) if self.as_text else obj}, ""
        if path == "/panel/api/xray/update":
            self.writes.append(form)
            if not self.accept:
                return 200, {"success": False}, ""
            written = json.loads(form["xraySetting"])
            self.config = written if not self.drift else template()
            return 200, {"success": True}, ""
        return 404, {}, ""


def client(panel):
    c = SanaeiClient(panel)
    c._csrf = "t"
    return c


@pytest.mark.parametrize("as_text", [False, True])
def test_the_client_writes_only_a_changed_template_and_proves_it_by_reading_it_back(as_text):
    panel = Panel(as_text=as_text)
    c = client(panel)
    change = lambda config: routing.apply_route(config, INBOUND, RID, "TUNNEL", 41234)
    assert c.update_xray(change) is True and len(panel.writes) == 1
    assert panel.writes[0]["outboundTestUrl"] == "https://t.example/"
    assert c.update_xray(change) is False and len(panel.writes) == 1                  # already as desired: no write


def test_a_rejected_write_or_a_template_that_does_not_stick_is_reported():
    with pytest.raises(PanelError, match="egress_template_rejected"):
        client(Panel(accept=False)).update_xray(lambda c: routing.apply_route(c, INBOUND, RID, "DIRECT"))
    with pytest.raises(PanelError, match="egress_readback_mismatch"):
        client(Panel(drift=True)).update_xray(lambda c: routing.apply_route(c, INBOUND, RID, "DIRECT"))


def test_an_ownership_conflict_aborts_before_anything_is_written():
    config = template()
    config["routing"]["rules"].append({"type": "field", "inboundTag": [INBOUND], "network": "udp", "outboundTag": "direct"})
    panel = Panel(config)
    with pytest.raises(ValueError, match="route_rule_ownership_conflict"):
        client(panel).update_xray(lambda c: routing.apply_route(c, INBOUND, RID, "DIRECT"))
    assert panel.writes == []


def test_an_unreadable_template_is_incompatible():
    class Odd(Panel):
        def __call__(self, method, path, **kw):
            return 200, {"success": True, "obj": "not json"}, ""
    with pytest.raises(PanelError, match="egress_template_incompatible"):
        client(Odd()).xray_template()
