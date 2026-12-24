import json

import pytest

from ng.clientapi import app_builder as ab
from ng.domain.rbac import Denied


class Owner:
    role = "owner"


class Agent:
    role = "reseller_admin"
    is_god = False


def png(size):
    return b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + size.to_bytes(4, "big") * 2 + b"\x08\x06\x00\x00\x00" + b"\x00" * 8


def test_builder_validates_every_input_and_only_the_administrator_or_god_may_use_it(tmp_path, monkeypatch):
    monkeypatch.setattr(ab, "DOMAINS", tmp_path / "domains.json")
    monkeypatch.setattr(ab, "TOOLS", tmp_path / "READY.json")
    b = ab.AppBuilder(tmp_path / "ab")
    with pytest.raises(Denied):
        b.view(Agent())
    for field, value, code in (("app_name", "x<y", "app_name_invalid"), ("package", "net.vipserver.vpnplus", "package_invalid"),
                               ("package", "Bad.Name", "package_invalid"), ("package", "a.b;rm -rf", "package_invalid"),
                               ("version_name", "1.0-beta", "version_name_invalid"), ("primary", "https://x/y", "primary_invalid")):
        with pytest.raises(ValueError, match=code):
            b.save(Owner(), {field: value})
    saved = b.save(Owner(), {"app_name": "My VPN", "package": "com.example.vpn", "primary": "https://Panel.Example.com/", "reserved": "spare.example.org"})
    assert (saved["primary"], saved["reserved"]) == ("panel.example.com", "spare.example.org")
    with pytest.raises(ValueError, match="logo_size"):
        b.set_logo(Owner(), png(100))
    b.set_logo(Owner(), png(512))
    with pytest.raises(ValueError, match="builder_not_installed"):
        b.request_build(Owner())
    (tmp_path / "READY.json").write_text("{}")
    job = b.request_build(Owner())
    assert (tmp_path / "ab/queue" / (job["id"] + ".json")).is_file()
    with pytest.raises(ValueError, match="build_in_progress"):
        b.request_build(Owner())
    status = tmp_path / "ab/builds" / job["id"] / "status.json"
    status.write_text(json.dumps({**job, "state": "done"}))
    with pytest.raises(ValueError, match="version_code_must_increase"):
        b.request_build(Owner())                                     # an update must carry a higher version code
    with pytest.raises(ValueError, match="build_missing"):
        b.artifact(Owner(), "../../etc/passwd", "apk")


def test_the_app_is_told_the_server_record_first_and_the_reserved_domain_even_without_dns(tmp_path, monkeypatch):
    monkeypatch.setattr(ab, "DOMAINS", tmp_path / "domains.json")
    b = ab.AppBuilder(tmp_path / "ab")
    b.save(Owner(), {"primary": "old.example.com", "reserved": "spare.example.org"})
    assert b.endpoints()["origins"] == ["https://old.example.com", "https://spare.example.org"]
    (tmp_path / "domains.json").write_text(json.dumps({"primary": "spare.example.org", "backup": "", "reserved": "next.example.net"}))
    assert b.endpoints()["origins"] == ["https://spare.example.org", "https://next.example.net"]       # after a promotion in vip


def test_the_worker_brands_a_copy_of_the_kit_with_escaped_values(tmp_path):
    from ng.clientapi import app_builder_worker as w
    res = tmp_path / "app/src/main/res"
    for folder in ("values", "values-en", "mipmap-anydpi", "mipmap-anydpi-v26"):
        (res / folder).mkdir(parents=True)
    (res / "values/strings.xml").write_text('<resources><string name="brand_name">VIP Server Team</string><string name="x">VIP Server Team متصل است</string></resources>')
    (res / "values-en/strings.xml").write_text('<resources><string name="brand_name">VIP Server Team</string></resources>')
    (tmp_path / "app/src/prod/res/values").mkdir(parents=True)
    (tmp_path / "app/src/prod/res/values/flavor.xml").write_text('<resources><string name="launcher_name" translatable="false">vipserver</string></resources>')
    w.brand(tmp_path, {"app_name": "Mehr & Co"}, png(512))
    assert "Mehr &amp; Co متصل است" in (res / "values/strings.xml").read_text()
    assert ">Mehr &amp; Co<" in (tmp_path / "app/src/prod/res/values/flavor.xml").read_text()
    assert "ap_builder_logo" in (res / "mipmap-anydpi-v26/ic_launcher.xml").read_text()
    with pytest.raises(ValueError, match="job_invalid"):
        w.validate({"id": "20261224T000000-abcdef", "app_name": "a", "package": "com.x.y", "version_name": "1.0", "version_code": 1, "primary": "a.b; touch /tmp/x"})


def test_the_panel_only_queues_a_fixed_validated_request_for_the_root_agent(tmp_path, monkeypatch):
    from ng.api import domain_panel as dp
    monkeypatch.setattr(dp, "OPS", tmp_path)
    with pytest.raises(Denied):
        dp.request(Agent(), "renew", dp.DomainRequest())
    for action, value, code in (("rm -rf", "", "unknown_action"), ("set_reserved", "x.example.com; reboot", "domain_invalid")):
        with pytest.raises(ValueError, match=code):
            dp.request(Owner(), action, dp.DomainRequest(value=value))
    dp.request(Owner(), "set_reserved", dp.DomainRequest(value="Spare.Example.org"))
    assert json.loads((tmp_path / "request.json").read_text())["value"] == "spare.example.org"
    with pytest.raises(ValueError, match="domain_request_pending"):
        dp.request(Owner(), "renew", dp.DomainRequest())
    assert dp.view(Owner())["pending"] is True
